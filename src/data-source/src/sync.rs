use anyhow::Context;
use data_source::codegen_schema_validator::UnsupportedConditionals;
use data_source::schema::TemporarySchemaDownload;
use data_source::{
    AWS_CLI_OPERATION_CATALOG_FILE, PreservedAwsCliCatalog, SourceCheckoutMode, SourceCheckoutProvenance, generate_all,
    generate_aws_cli_catalog_with_provenance, preserve_aws_cli_catalog, resolve_aws_cli_checkout,
    resolve_cfn_lint_checkout, restore_aws_cli_catalog, sync_upstream_with_provenance,
};
use log::{error, info};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args: Vec<String> = env::args().collect();

    let mut rule_source_root: Option<String> = None;
    let mut aws_cli_root: Option<PathBuf> = None;
    let mut checkout_mode = SourceCheckoutMode::Manual;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--cfn-lint-root" => {
                i += 1;
                if i >= args.len() {
                    error!("--cfn-lint-root requires a path argument");
                    process::exit(1);
                }
                rule_source_root = Some(args[i].clone());
            }
            "--aws-cli-root" => {
                i += 1;
                if i >= args.len() {
                    error!("--aws-cli-root requires a path argument");
                    process::exit(1);
                }
                aws_cli_root = Some(PathBuf::from(&args[i]));
            }
            "--pinned-source-releases" => {
                checkout_mode = SourceCheckoutMode::Pinned;
            }
            "--help" | "-h" => {
                print_usage();
                return Ok(());
            }
            other => {
                error!("Unknown argument '{}'", other);
                print_usage();
                process::exit(1);
            }
        }
        i += 1;
    }

    let rule_source_root = rule_source_root.ok_or_else(|| anyhow::anyhow!("--cfn-lint-root <DIR> is required"))?;
    let cfn_lint_provenance = resolve_cfn_lint_checkout(Path::new(&rule_source_root), checkout_mode)?;
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let handwritten_dir = manifest.join("handwritten");

    let repo = manifest.ancestors().nth(2).context("cannot locate repository root")?;
    let scratch = repo.join("tmp/manual-schema-sync");
    fs::create_dir_all(&scratch)?;
    let lock =
        fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(scratch.join("sync.lock"))?;
    lock.try_lock().context("cannot acquire the data sync lock")?;

    // Read the previous catalog before preparing a new tree when the caller
    // requested a refresh without an AWS CLI checkout.
    let catalog_step = match aws_cli_root {
        Some(aws_cli_root) => {
            let provenance = resolve_aws_cli_checkout(&aws_cli_root, checkout_mode)?;
            CatalogStep::Generate { aws_cli_root, provenance }
        }
        None => CatalogStep::Restore(preserve_aws_cli_catalog(&manifest.join("generated"))?.ok_or_else(|| {
            anyhow::anyhow!(
                "no AWS CLI operation catalog exists at generated/data/{AWS_CLI_OPERATION_CATALOG_FILE}; \
                 pass --aws-cli-root <DIR> so sync can generate it"
            )
        })?),
    };

    let catalog_is_release = match &catalog_step {
        CatalogStep::Generate { provenance, .. } => provenance.is_exact_release(),
        CatalogStep::Restore(preserved) => preserved.is_exact_release(),
    };
    anyhow::ensure!(
        checkout_mode != SourceCheckoutMode::Pinned || catalog_is_release,
        "pinned sync requires a release AWS CLI catalog; supply its clean tagged checkout"
    );
    let output_root = scratch.join(format!("{}-{}", chrono::Utc::now().format("%Y%m%dT%H%M%S%.9f"), process::id()));
    fs::create_dir(&output_root)?;
    info!("Preparing refresh in {}", output_root.display());
    let upstream_dir = output_root.join("upstream");
    let generated_dir = output_root.join("generated");

    let prepare = (|| -> anyhow::Result<()> {
        sync_upstream_with_provenance(&upstream_dir, &rule_source_root, &cfn_lint_provenance)?;
        generate_all(&upstream_dir, &generated_dir, &handwritten_dir)?;
        match catalog_step {
            CatalogStep::Generate { aws_cli_root, provenance } => {
                generate_aws_cli_catalog_with_provenance(&upstream_dir, &generated_dir, &aws_cli_root, &provenance)
            }
            CatalogStep::Restore(preserved) => restore_aws_cli_catalog(&generated_dir, preserved),
        }?;
        cfn_lint_provenance.verify_unchanged()
    })();
    if let Err(error) = prepare {
        fs::remove_dir_all(&output_root)
            .with_context(|| format!("failed to clean {} after {error:#}", output_root.display()))?;
        if checkout_mode == SourceCheckoutMode::Pinned {
            if error.is::<TemporarySchemaDownload>() {
                eprintln!("{error:#}");
                process::exit(75);
            }
            if error.is::<UnsupportedConditionals>() {
                eprintln!("{error:#}");
                process::exit(78);
            }
        }
        return Err(error);
    }
    publish_refresh(&output_root, &manifest)?;
    fs::remove_dir_all(&output_root).with_context(|| format!("failed to clean {}", output_root.display()))?;
    info!("Sync and generation complete in {}", manifest.display());
    Ok(())
}

/// How the sync ends up with an AWS CLI operation catalog in `generated/data`.
enum CatalogStep {
    /// Derive a fresh catalog from the botocore models bundled in this AWS CLI checkout.
    Generate { aws_cli_root: PathBuf, provenance: SourceCheckoutProvenance },
    /// Carry the committed catalog across the sync and re-verify it against the refreshed schemas.
    Restore(PreservedAwsCliCatalog),
}

/// Install the completed refresh together. Keep the previous directories
/// available for rollback until both replacements have succeeded.
fn publish_refresh(staging: &Path, destination: &Path) -> anyhow::Result<()> {
    let previous = staging.join("previous");
    fs::create_dir(&previous)?;
    let mut moves = Vec::new();
    let mut move_directory = |from: PathBuf, to: PathBuf| -> anyhow::Result<()> {
        fs::rename(&from, &to).with_context(|| format!("failed to move {} to {}", from.display(), to.display()))?;
        moves.push((from, to));
        Ok(())
    };
    let install = (|| -> anyhow::Result<()> {
        for name in ["upstream", "generated"] {
            let target = destination.join(name);
            if target.try_exists()? {
                move_directory(target.clone(), previous.join(name))?;
            }
            move_directory(staging.join(name), target)?;
        }
        Ok(())
    })();
    if let Err(error) = install {
        for (from, to) in moves.into_iter().rev() {
            fs::rename(&to, &from).with_context(|| {
                format!("failed to restore {} from {} after {error:#}", from.display(), to.display())
            })?;
        }
        return Err(error);
    }
    Ok(())
}

fn print_usage() {
    eprintln!(
        "Usage: cargo run -p cloudformation-validate-data-source --features maintenance --example sync -- --cfn-lint-root <DIR> [--aws-cli-root <DIR>] [--pinned-source-releases]

Supply both checkout roots for a full refresh of schemas, cfn-lint data, and AWS CLI
operations. Omitting --aws-cli-root refreshes schemas and cfn-lint while reusing and
checking the existing AWS CLI catalog.
All revisions update the working tree after generation succeeds. Local revisions record
their commit and dirty status. --pinned-source-releases requires clean exact X.Y.Z release tags.

Options:
  --cfn-lint-root <DIR>         Path to cfn-lint repo (required)
  --aws-cli-root <DIR>          Path to a local aws-cli checkout (optional)
  --pinned-source-releases      Require clean exact release tags for supplied checkouts
  -h, --help                    Show this help"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refresh_directories(label: &str) -> (PathBuf, PathBuf, PathBuf) {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tmp").join(format!(
            "sync-{label}-{}-{}",
            chrono::Utc::now().format("%Y%m%dT%H%M%S%.9f"),
            process::id()
        ));
        let staging = root.join("staging");
        let destination = root.join("data-source");
        for directory in [staging.join("upstream"), destination.join("upstream"), destination.join("generated")] {
            fs::create_dir_all(directory).unwrap();
        }
        fs::write(staging.join("upstream/schema"), "new").unwrap();
        fs::write(destination.join("upstream/schema"), "old").unwrap();
        fs::write(destination.join("generated/removed"), "old").unwrap();
        (root, staging, destination)
    }

    #[test]
    fn completed_refresh_replaces_consumed_inputs_and_removes_retired_files() {
        let (root, staging, destination) = refresh_directories("success");
        fs::create_dir_all(staging.join("generated/data")).unwrap();
        let manifest = r#"{
            "cfn_lint_version":"https://github.com/aws-cloudformation/cfn-lint@1.64.0+git.2e96cb03e33acdcfa592eb4503839841db3f8c8e.dirty",
            "aws_cli_version":"https://github.com/aws/aws-cli@2.44.8+git.2c1e118978d07f4fa9ac5306cad9f29c907df6f3",
            "resource_schema_version":"https://github.com/aws-cloudformation/resource-provider-enhanced-schemas@2026-12-22T18:09:00Z"
        }"#;
        fs::write(staging.join("generated/data/source_versions.json"), manifest).unwrap();

        publish_refresh(&staging, &destination).unwrap();

        assert_eq!(fs::read_to_string(destination.join("generated/data/source_versions.json")).unwrap(), manifest);
        assert_eq!(fs::read_to_string(destination.join("upstream/schema")).unwrap(), "new");
        assert!(!destination.join("generated/removed").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_generated_directory_replacement_restores_previous_inputs() {
        let (root, staging, destination) = refresh_directories("rollback");

        publish_refresh(&staging, &destination).expect_err("the generated directory is absent");

        assert_eq!(fs::read_to_string(destination.join("upstream/schema")).unwrap(), "old");
        assert_eq!(fs::read_to_string(destination.join("generated/removed")).unwrap(), "old");
        fs::remove_dir_all(root).unwrap();
    }
}

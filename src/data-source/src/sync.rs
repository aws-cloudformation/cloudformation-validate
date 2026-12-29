use anyhow::Context;
use data_source::codegen_schema_validator::UnsupportedConditionals;
use data_source::schema::TemporarySchemaDownload;
use data_source::source_versions::{SOURCE_VERSIONS_FILE, SourceVersions};
use data_source::{
    AWS_CLI_OPERATION_CATALOG_FILE, PreservedAwsCliCatalog, SourceCheckoutMode, SourceCheckoutProvenance,
    generate_all_with_baseline, generate_aws_cli_catalog_with_provenance, preserve_aws_cli_catalog,
    resolve_aws_cli_checkout, resolve_cfn_lint_checkout, restore_aws_cli_catalog, sync_upstream_with_provenance,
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

    if checkout_mode == SourceCheckoutMode::Pinned {
        let pins = SourceVersions::read(&manifest.join("generated/data").join(SOURCE_VERSIONS_FILE))
            .map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            pins.cfn_lint_version == cfn_lint_provenance.recorded_source(),
            "pinned sync requires the recorded cfn-lint release {}; use a manual sync to update it",
            pins.cfn_lint_version
        );
        let matches_aws_cli_pin = match &catalog_step {
            CatalogStep::Generate { provenance, .. } => {
                pins.aws_cli_version.as_deref() == Some(provenance.recorded_source())
            }
            CatalogStep::Restore(preserved) => preserved.is_exact_release(),
        };
        anyhow::ensure!(
            matches_aws_cli_pin,
            "pinned sync requires the recorded AWS CLI release; use a manual sync to update it"
        );
    }
    let output_root = scratch.join(format!("{}-{}", chrono::Utc::now().format("%Y%m%dT%H%M%S%.9f"), process::id()));
    fs::create_dir(&output_root)?;
    info!("Preparing refresh in {}", output_root.display());
    let upstream_dir = output_root.join("upstream");
    let generated_dir = output_root.join("generated");

    let prepare = (|| -> anyhow::Result<()> {
        sync_upstream_with_provenance(&upstream_dir, &rule_source_root, &cfn_lint_provenance)?;
        if checkout_mode == SourceCheckoutMode::Pinned {
            // Lifecycle bands depend on the day of the sync, independently of either schema source.
            let lifecycle = Path::new("data/lambda_runtimes.json");
            fs::copy(manifest.join("generated").join(lifecycle), generated_dir.join(lifecycle))
                .context("failed to preserve the pinned Lambda runtime lifecycle")?;
        }
        generate_all_with_baseline(
            &upstream_dir,
            &generated_dir,
            &handwritten_dir,
            &manifest.join("generated/schema-validator/compiled_schemas.json"),
        )?;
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
their commit and dirty status. --pinned-source-releases requires the clean exact release tags recorded in the manifest.

Options:
  --cfn-lint-root <DIR>         Path to cfn-lint repo (required)
  --aws-cli-root <DIR>          Path to a local aws-cli checkout (optional)
  --pinned-source-releases      Use the tool releases recorded in generated/data/source_versions.json
  -h, --help                    Show this help"
    );
}

use anyhow::Context;
use data_source::codegen_schema_validator::UnsupportedConditionals;
use data_source::{
    AWS_CLI_OPERATION_CATALOG_FILE, PreservedAwsCliCatalog, SourceCheckoutMode, SourceCheckoutProvenance, generate_all,
    generate_aws_cli_catalog_with_provenance, preserve_aws_cli_catalog, resolve_aws_cli_checkout,
    resolve_cfn_lint_checkout, restore_aws_cli_catalog, sync_upstream_with_provenance,
};
use log::{error, info};
use std::env;
use std::fs;
use std::io::ErrorKind;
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

    // The AWS CLI operation catalog lives in `generated/data`, which is cleared
    // below. Without an AWS CLI checkout to regenerate it from, the committed
    // catalog is carried across the sync; the build script cannot compile the
    // data-source crate without one, so a first sync must supply the checkout.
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
    let output_root = if !cfn_lint_provenance.is_exact_release() || !catalog_is_release {
        let repo = manifest.ancestors().nth(2).context("cannot locate repository root")?;
        let scratch = repo.join("tmp/manual-schema-sync");
        fs::create_dir_all(&scratch)?;
        let directory = scratch.join(format!("{}-{}", chrono::Utc::now().format("%Y%m%dT%H%M%S%.9f"), process::id()));
        fs::create_dir(&directory)?;
        info!("Writing local revision output to {}", directory.display());
        directory
    } else {
        manifest
    };
    let upstream_dir = output_root.join("upstream");
    let generated_dir = output_root.join("generated");

    // Every file under these directories is rewritten by a full sync, so clear
    // them first: a source that stops being produced must not linger as a stale
    // artifact. `generated/data` is shared by the sync and generate phases and can
    // only be cleared here, ahead of both.
    for cache_directory in [upstream_dir.clone(), generated_dir.join("patched_schemas"), generated_dir.join("data")] {
        clear_cache_directory(&cache_directory)?;
    }

    sync_upstream_with_provenance(&upstream_dir, &rule_source_root, &cfn_lint_provenance)?;
    if let Err(error) = generate_all(&upstream_dir, &generated_dir, &handwritten_dir) {
        if checkout_mode == SourceCheckoutMode::Pinned && error.is::<UnsupportedConditionals>() {
            eprintln!("{error:#}");
            process::exit(78);
        }
        return Err(error);
    }
    match catalog_step {
        CatalogStep::Generate { aws_cli_root, provenance } => {
            generate_aws_cli_catalog_with_provenance(&upstream_dir, &generated_dir, &aws_cli_root, &provenance)?
        }
        CatalogStep::Restore(preserved) => restore_aws_cli_catalog(&generated_dir, preserved)?,
    }

    info!("Sync and generation complete");
    Ok(())
}

/// How the sync ends up with an AWS CLI operation catalog in `generated/data`.
enum CatalogStep {
    /// Derive a fresh catalog from the botocore models bundled in this AWS CLI checkout.
    Generate { aws_cli_root: PathBuf, provenance: SourceCheckoutProvenance },
    /// Carry the committed catalog across the sync and re-verify it against the refreshed schemas.
    Restore(PreservedAwsCliCatalog),
}

fn clear_cache_directory(cache_directory: &Path) -> anyhow::Result<()> {
    fs::remove_dir_all(cache_directory)
        .or_else(|error| if error.kind() == ErrorKind::NotFound { Ok(()) } else { Err(error) })
        .with_context(|| format!("failed to clear cache directory {}", cache_directory.display()))
}

fn print_usage() {
    eprintln!(
        "Usage: cargo run -p cloudformation-validate-data-source --features maintenance --example sync -- --cfn-lint-root <DIR> [--aws-cli-root <DIR>] [--pinned-source-releases]

Refreshes all upstream sources, records their versions, and generates every output.
Local revisions outside clean release tags write to tmp/manual-schema-sync/ with their commit and dirty status in provenance. --pinned-source-releases requires numeric X.Y.Z versions at clean exact release tags.
With --aws-cli-root, the AWS CLI operation catalog is regenerated from that checkout's
bundled botocore models as the final step; without it, the committed catalog is kept
and re-verified against the refreshed schemas.

Options:
  --cfn-lint-root <DIR>         Path to cfn-lint repo (required)
  --aws-cli-root <DIR>          Path to a local aws-cli checkout (optional)
  --pinned-source-releases      Require clean exact release tags for supplied checkouts
  -h, --help                    Show this help"
    );
}

use crate::SyncStats;
use crate::checkout::{
    PYTHON_ENVIRONMENT_GUIDANCE, SourceCheckoutMode, SourceCheckoutProvenance, SourceCheckoutRequest,
    read_python_version_assignment, resolve_source_checkout,
};
use crate::schema::schema_dir;
use crate::source_versions::CFN_LINT_SOURCE;
use log::info;
use std::path::Path;
use std::process::Command;

/// Data files emitted by the cfn-lint table extractor into the generated data
/// directory. These originate as Python dicts inside cfn-lint rule code, so a
/// Python helper imports cfn-lint and writes them as JSON rather than us
/// re-parsing Python or hand-copying values. Every file listed here is embedded
/// into the binary.
const EXTRACTED_FILES: &[&str] =
    &["retention_period_requirements.json", "codepipeline_action_artifact_counts.json", "cfnlint_rule_tables.json"];

/// File stem of the raw GetAtt additions the extractor writes into the upstream
/// directory. Unlike [`EXTRACTED_FILES`], this is an intermediate: the generate
/// phase folds it into `getatt_attributes.json`, so it is never embedded and
/// lives alongside the other raw synced sources rather than in `generated/`.
pub const GETATT_ADDITIONS_NAME: &str = "getatt_additions";

fn extract_cfn_lint_version(rule_source_dir: &Path) -> anyhow::Result<String> {
    let source_dir = rule_source_dir.join("src");
    anyhow::ensure!(source_dir.is_dir(), "cfn-lint source directory not found at {}", source_dir.display());

    let output = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts"))
        .arg("-c")
        .arg("import sys; from pathlib import Path; from sync_cfnlint_data import load_cfn_lint_checkout; print(load_cfn_lint_checkout(Path(sys.argv[1])))")
        .arg(&source_dir)
        .output()
        .map_err(|error| {
            anyhow::anyhow!(
                "failed to start python3 for cfn-lint checkout {}: {error}. {PYTHON_ENVIRONMENT_GUIDANCE}",
                rule_source_dir.display()
            )
        })?;
    if !output.status.success() {
        anyhow::bail!(
            "failed to import cfn-lint from checkout {} with python3 ({}):\n{}\n{}",
            rule_source_dir.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr),
            PYTHON_ENVIRONMENT_GUIDANCE
        );
    }
    parse_cfn_lint_version(&output.stdout)
}

fn parse_cfn_lint_version(stdout: &[u8]) -> anyhow::Result<String> {
    let output = std::str::from_utf8(stdout)?;
    let version = output.trim();
    anyhow::ensure!(!version.is_empty(), "cfn-lint version output was blank");
    anyhow::ensure!(version.split_whitespace().count() == 1, "cfn-lint version output contained multiple values");
    Ok(format!("{CFN_LINT_SOURCE}@{version}"))
}

pub fn resolve_cfn_lint_checkout(
    rule_source_dir: &Path,
    mode: SourceCheckoutMode,
) -> anyhow::Result<SourceCheckoutProvenance> {
    let canonical_root = std::fs::canonicalize(rule_source_dir)?;
    let rule_source_dir = canonical_root.as_path();
    let version_file = rule_source_dir.join("src/cfnlint/version.py");
    let release = read_python_version_assignment(&version_file, "__version__", "cfn-lint")?;
    let provenance = resolve_source_checkout(
        SourceCheckoutRequest {
            checkout_root: rule_source_dir,
            release: &release,
            source_url: CFN_LINT_SOURCE,
            display_name: "cfn-lint",
        },
        mode,
    )?;

    let imported_version = extract_cfn_lint_version(rule_source_dir)?;
    anyhow::ensure!(
        imported_version == format!("{CFN_LINT_SOURCE}@{release}"),
        "cfn-lint imported version {imported_version} does not match {}",
        version_file.display()
    );
    info!("Resolved cfn-lint checkout provenance {}", provenance.recorded_source());
    Ok(provenance)
}

#[deprecated(note = "use resolve_cfn_lint_checkout with an explicit SourceCheckoutMode")]
pub fn verify_cfn_lint_checkout(rule_source_dir: &Path) -> anyhow::Result<String> {
    resolve_cfn_lint_checkout(rule_source_dir, SourceCheckoutMode::Pinned)
        .map(|provenance| provenance.recorded_source().to_string())
}

/// Run `scripts/sync_cfnlint_data.py` to extract data tables embedded in
/// cfn-lint's Python rule code. Embedded tables go to `data_output_dir`; the raw
/// GetAtt additions intermediate goes to `upstream_dir`.
pub fn sync_cfnlint_tables(
    rule_source_dir: &Path,
    data_output_dir: &Path,
    upstream_dir: &Path,
) -> anyhow::Result<(SyncStats, String)> {
    let provenance = resolve_cfn_lint_checkout(rule_source_dir, SourceCheckoutMode::Manual)?;
    let stats = extract_cfnlint_tables(provenance.root(), data_output_dir, upstream_dir)?;
    provenance.verify_unchanged()?;
    Ok((stats, provenance.recorded_source().to_string()))
}

pub(crate) fn extract_cfnlint_tables(
    rule_source_dir: &Path,
    data_output_dir: &Path,
    upstream_dir: &Path,
) -> anyhow::Result<SyncStats> {
    let mut stats = SyncStats::default();

    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = manifest.join("scripts").join("sync_cfnlint_data.py");
    anyhow::ensure!(script.exists(), "cfn-lint table extractor not found at {}", script.display());

    info!("Extracting cfn-lint data tables via {}", script.display());
    let output = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg(&script)
        .arg("--cfn-lint-root")
        .arg(rule_source_dir)
        .arg("--schema-root")
        .arg(schema_dir(upstream_dir))
        .arg("--out")
        .arg(data_output_dir)
        .arg("--upstream-out")
        .arg(upstream_dir)
        .output()?;

    if !output.status.success() {
        anyhow::bail!(
            "cfn-lint table extractor failed ({}):\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    // The extractor logs per-type skips to stderr; surface them at info level.
    let stderr = String::from_utf8_lossy(&output.stderr);
    for line in stderr.lines().filter(|l| !l.trim().is_empty()) {
        info!("  cfnlint-tables: {}", line.trim());
    }

    for file in EXTRACTED_FILES {
        let path = data_output_dir.join(file);
        anyhow::ensure!(path.exists(), "extractor did not produce expected file: {}", path.display());
        stats.files_written += 1;
    }
    let getatt_additions = upstream_dir.join(format!("{GETATT_ADDITIONS_NAME}.json"));
    anyhow::ensure!(
        getatt_additions.exists(),
        "extractor did not produce expected file: {}",
        getatt_additions.display()
    );
    stats.files_written += 1;

    info!("Extracted {} cfn-lint data tables", stats.files_written);
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cfn_lint_version_parses_single_value() {
        assert_eq!(
            parse_cfn_lint_version(b"1.54.0\n").expect("version should parse"),
            "https://github.com/aws-cloudformation/cfn-lint@1.54.0"
        );
    }

    #[test]
    fn cfn_lint_version_rejects_blank_output() {
        assert!(parse_cfn_lint_version(b" \n").is_err());
    }

    #[test]
    fn cfn_lint_version_rejects_multiple_values() {
        let error = parse_cfn_lint_version(b"1.54.0\nunexpected\n").expect_err("multiple values must fail");
        assert!(error.to_string().contains("multiple values"));
    }

    #[test]
    fn cfn_lint_version_rejects_non_utf8_output() {
        assert!(parse_cfn_lint_version(&[0xff]).is_err());
    }

    #[test]
    fn cfn_lint_import_error_explains_how_to_activate_the_checkout_environment() {
        let checkout = std::env::temp_dir().join(format!("cfn-lint-import-error-{}", std::process::id()));
        let package = checkout.join("src/cfnlint");
        let _ = std::fs::remove_dir_all(&checkout);
        std::fs::create_dir_all(&package).unwrap();
        std::fs::write(package.join("__init__.py"), "import dependency_that_is_not_installed\n").unwrap();
        std::fs::write(package.join("version.py"), "__version__ = '1.2.3'\n").unwrap();

        let error = extract_cfn_lint_version(&checkout).expect_err("missing dependencies must reject the checkout");
        let message = error.to_string();

        assert!(
            message.contains("python3 -m pip install <cfn-lint-root> [<aws-cli-root>]"),
            "error must give the shared environment command: {message}"
        );
        assert!(message.contains(&checkout.display().to_string()), "error must identify the checkout: {message}");
        std::fs::remove_dir_all(checkout).unwrap();
    }

    #[test]
    fn cfn_lint_preflight_rejects_a_checkout_without_its_package_initializer() {
        let checkout = std::env::temp_dir().join(format!("cfn-lint-missing-package-{}", std::process::id()));
        let package = checkout.join("src/cfnlint");
        std::fs::create_dir_all(&package).unwrap();
        std::fs::write(package.join("version.py"), "__version__ = '1.2.3'\n").unwrap();

        let error = extract_cfn_lint_version(&checkout).unwrap_err();

        assert!(error.to_string().contains("__init__.py"), "{error}");
        assert!(error.to_string().contains("does not contain the Python package"), "{error}");
        std::fs::remove_dir_all(checkout).unwrap();
    }
}

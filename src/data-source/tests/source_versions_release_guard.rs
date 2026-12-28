use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

fn identifies_source_revision(source: &str, prefix: &str) -> bool {
    let Some(version) = source.strip_prefix(prefix) else {
        return false;
    };
    if let Some((package, revision)) = version.rsplit_once("+git.") {
        let commit = revision.strip_suffix(".dirty").unwrap_or(revision);
        return !package.trim().is_empty()
            && matches!(commit.len(), 40 | 64)
            && commit.bytes().all(|byte| byte.is_ascii_hexdigit());
    }
    let parts: Vec<&str> = version.split('.').collect();
    parts.len() == 3 && parts.iter().all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

#[test]
fn generated_manifest_identifies_the_selected_sources() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("generated/data/source_versions.json");
    let contents =
        fs::read(&manifest_path).unwrap_or_else(|error| panic!("failed to read {}: {error}", manifest_path.display()));
    let manifest: serde_json::Value = serde_json::from_slice(&contents)
        .unwrap_or_else(|error| panic!("failed to parse {}: {error}", manifest_path.display()));
    let fields: BTreeSet<&str> = manifest
        .as_object()
        .unwrap_or_else(|| panic!("{} must contain a JSON object", manifest_path.display()))
        .keys()
        .map(String::as_str)
        .collect();
    let expected_fields = BTreeSet::from(["aws_cli_version", "cfn_lint_version", "resource_schema_version"]);

    assert_eq!(fields, expected_fields, "the generated source manifest must identify all three sources");
    assert!(
        manifest["cfn_lint_version"].as_str().is_some_and(|source| identifies_source_revision(
            source,
            "https://github.com/aws-cloudformation/cfn-lint@"
        )),
        "cfn_lint_version must identify a release or the selected checkout revision"
    );
    assert!(
        manifest["aws_cli_version"]
            .as_str()
            .is_some_and(|source| identifies_source_revision(source, "https://github.com/aws/aws-cli@")),
        "aws_cli_version must identify a release or the selected checkout revision"
    );
}

#[test]
fn local_source_versions_require_a_complete_commit() {
    let prefix = "https://github.com/aws/aws-cli@";
    let local = format!("{prefix}2.44.8+git.2c1e118978d07f4fa9ac5306cad9f29c907df6f3");
    assert!(identifies_source_revision(&local, prefix));
    assert!(identifies_source_revision(&format!("{local}.dirty"), prefix));
    assert!(!identifies_source_revision(&format!("{prefix}2.44.8+git.abc.dirty"), prefix));
    assert!(!identifies_source_revision(&format!("{prefix}2.44.8.dirty"), prefix));
}

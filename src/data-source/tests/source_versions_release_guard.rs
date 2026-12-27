use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

fn is_release_source(source: &str, prefix: &str) -> bool {
    let Some(version) = source.strip_prefix(prefix) else {
        return false;
    };
    let parts: Vec<&str> = version.split('.').collect();
    parts.len() == 3 && parts.iter().all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

#[test]
fn committed_source_versions_use_reproducible_release_pins() {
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

    assert_eq!(
        fields, expected_fields,
        "committed source_versions.json must contain exactly the three release fields used by automation"
    );
    assert!(
        manifest["cfn_lint_version"]
            .as_str()
            .is_some_and(|source| is_release_source(source, "https://github.com/aws-cloudformation/cfn-lint@")),
        "cfn_lint_version must identify an X.Y.Z release"
    );
    assert!(
        manifest["aws_cli_version"]
            .as_str()
            .is_some_and(|source| is_release_source(source, "https://github.com/aws/aws-cli@")),
        "aws_cli_version must identify an X.Y.Z release"
    );
}

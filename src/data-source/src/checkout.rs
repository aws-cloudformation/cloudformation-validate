use std::path::Path;
use std::process::Command;

fn git_output(checkout: &Path, arguments: &[&str]) -> anyhow::Result<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(checkout)
        .args(arguments)
        .output()
        .map_err(|error| anyhow::anyhow!("failed to run git in {}: {error}", checkout.display()))?;
    anyhow::ensure!(
        output.status.success(),
        "git {} failed in {} ({}): {}",
        arguments.join(" "),
        checkout.display(),
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    String::from_utf8(output.stdout).map_err(anyhow::Error::msg)
}

/// Require a clean checkout whose HEAD is tagged with the reported release.
///
/// Accepts both `X.Y.Z` and `vX.Y.Z` tag conventions. The version string alone
/// is insufficient provenance because projects commonly retain it on commits
/// made after a release.
pub fn require_exact_release_checkout(checkout: &Path, release: &str, source_name: &str) -> anyhow::Result<()> {
    anyhow::ensure!(checkout.is_dir(), "{source_name} checkout not found at {}", checkout.display());
    anyhow::ensure!(!release.trim().is_empty(), "{source_name} release version is blank");

    let head = git_output(checkout, &["rev-parse", "HEAD"])?;
    let tags = git_output(checkout, &["tag", "--points-at", "HEAD", "--list"])?;
    let expected_tags = [release.to_string(), format!("v{release}")];
    let matching_tag = tags.lines().find(|tag| expected_tags.iter().any(|expected| expected == tag));
    anyhow::ensure!(
        matching_tag.is_some(),
        "{source_name} checkout {} is at commit {} but not exact release tag '{}' or 'v{}'",
        checkout.display(),
        head.trim(),
        release,
        release
    );

    let status = git_output(checkout, &["status", "--porcelain"])?;
    anyhow::ensure!(
        status.trim().is_empty(),
        "{source_name} checkout {} has tracked or untracked changes; use a clean release checkout",
        checkout.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temporary_repository(label: &str) -> std::path::PathBuf {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("cloudformation-validate-{label}-{nonce}"));
        fs::create_dir_all(&path).unwrap();
        let run = |arguments: &[&str]| {
            let status = Command::new("git").arg("-C").arg(&path).args(arguments).status().unwrap();
            assert!(status.success(), "git command failed: {arguments:?}");
        };
        run(&["init", "--quiet"]);
        run(&["config", "user.email", "test@example.com"]);
        run(&["config", "user.name", "Test User"]);
        fs::write(path.join("source.txt"), "release\n").unwrap();
        run(&["add", "source.txt"]);
        run(&["commit", "--quiet", "-m", "release"]);
        run(&["tag", "v1.2.3"]);
        path
    }

    fn commit(checkout: &Path, contents: &str) {
        fs::write(checkout.join("source.txt"), contents).unwrap();
        let status =
            Command::new("git").arg("-C").arg(checkout).args(["commit", "--quiet", "-am", "next"]).status().unwrap();
        assert!(status.success());
    }

    #[test]
    fn exact_clean_release_tag_is_accepted() {
        let checkout = temporary_repository("exact-tag");
        require_exact_release_checkout(&checkout, "1.2.3", "test source").unwrap();
        fs::remove_dir_all(checkout).unwrap();
    }

    #[test]
    fn commit_beyond_reported_release_is_rejected() {
        let checkout = temporary_repository("beyond-tag");
        commit(&checkout, "after release\n");
        let error = require_exact_release_checkout(&checkout, "1.2.3", "test source").unwrap_err();
        assert!(error.to_string().contains("not exact release tag"), "{error}");
        fs::remove_dir_all(checkout).unwrap();
    }

    #[test]
    fn dirty_release_checkout_is_rejected() {
        let checkout = temporary_repository("dirty-tag");
        fs::write(checkout.join("source.txt"), "modified\n").unwrap();
        let error = require_exact_release_checkout(&checkout, "1.2.3", "test source").unwrap_err();
        assert!(error.to_string().contains("has tracked or untracked changes"), "{error}");
        fs::remove_dir_all(checkout).unwrap();
    }
}

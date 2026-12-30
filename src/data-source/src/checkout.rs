use anyhow::Context;
use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::path::Path;
use std::process::Command;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceCheckoutMode {
    Manual,
    Pinned,
}

pub(crate) struct SourceCheckoutRequest<'a> {
    pub checkout_root: &'a Path,
    pub release: &'a str,
    pub source_url: &'a str,
    pub display_name: &'a str,
}

pub(crate) const PYTHON_ENVIRONMENT_GUIDANCE: &str = "Activate one Python environment containing the selected cfn-lint checkout and, when supplied, the AWS CLI checkout. Create it with `python3 -m venv <venv>`, activate it, then run `python3 -m pip install <cfn-lint-root> [<aws-cli-root>]` before rerunning sync.";

/// Import source directly. CPython looks for cached bytecode even with -B.
/// A regular file as the cache prefix cannot contain any cached modules.
pub(crate) fn source_python() -> std::io::Result<Command> {
    let mut python = Command::new("python3");
    python.env("PYTHONDONTWRITEBYTECODE", "1").env("PYTHONPYCACHEPREFIX", std::env::current_exe()?);
    Ok(python)
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CheckoutState {
    head: String,
    status: String,
    tags: String,
    masked_tracked_input: Option<String>,
    working_tree_fingerprint: u64,
}

impl CheckoutState {
    fn is_clean(&self) -> bool {
        self.status.trim().is_empty() && self.masked_tracked_input.is_none()
    }

    fn has_release_tag(&self, release: &str) -> bool {
        let expected_tags = [release.to_string(), format!("v{release}")];
        self.tags.lines().any(|tag| expected_tags.iter().any(|expected| expected == tag))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceCheckoutProvenance {
    checkout_root: std::path::PathBuf,
    display_name: String,
    release: String,
    release_source: String,
    state: CheckoutState,
}

impl SourceCheckoutProvenance {
    pub(crate) fn root(&self) -> &Path {
        &self.checkout_root
    }

    pub fn is_exact_release(&self) -> bool {
        is_production_release(&self.release) && self.state.is_clean() && self.state.has_release_tag(&self.release)
    }

    pub fn release(&self) -> &str {
        &self.release
    }

    pub fn release_source(&self) -> &str {
        &self.release_source
    }

    pub(crate) fn verify_checkout_root(&self, checkout_root: &Path) -> anyhow::Result<()> {
        let checkout_root = fs::canonicalize(checkout_root)
            .map_err(|error| anyhow::anyhow!("failed to resolve checkout {}: {error}", checkout_root.display()))?;
        anyhow::ensure!(
            checkout_root == self.checkout_root,
            "{} provenance belongs to {}, not {}",
            self.display_name,
            self.checkout_root.display(),
            checkout_root.display()
        );
        Ok(())
    }

    pub fn verify_unchanged(&self) -> anyhow::Result<()> {
        let checkout_root = validate_checkout_root(&self.checkout_root, &self.display_name)?;
        let current_state = read_checkout_state(&checkout_root)?;
        anyhow::ensure!(
            current_state == self.state,
            "{} checkout {} changed during synchronization",
            self.display_name,
            checkout_root.display()
        );
        Ok(())
    }
}

fn git_output_bytes(checkout: &Path, arguments: &[&str]) -> anyhow::Result<Vec<u8>> {
    let output = Command::new("git")
        .arg("--no-optional-locks")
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
    Ok(output.stdout)
}

fn git_output(checkout: &Path, arguments: &[&str]) -> anyhow::Result<String> {
    String::from_utf8(git_output_bytes(checkout, arguments)?).map_err(|error| {
        anyhow::anyhow!("git {} returned non-UTF-8 output in {}: {error}", arguments.join(" "), checkout.display())
    })
}

fn validate_checkout_root(checkout: &Path, source_name: &str) -> anyhow::Result<std::path::PathBuf> {
    anyhow::ensure!(checkout.is_dir(), "{source_name} checkout not found at {}", checkout.display());
    let checkout_root = fs::canonicalize(checkout)
        .map_err(|error| anyhow::anyhow!("failed to resolve {source_name} checkout {}: {error}", checkout.display()))?;
    let git_root = git_output(&checkout_root, &["rev-parse", "--show-toplevel"])?;
    let git_root = fs::canonicalize(git_root.trim())
        .map_err(|error| anyhow::anyhow!("failed to resolve {source_name} Git root {}: {error}", git_root.trim()))?;
    anyhow::ensure!(
        git_root == checkout_root,
        "{source_name} checkout {} is inside Git repository {}; pass the repository root",
        checkout.display(),
        git_root.display()
    );
    Ok(checkout_root)
}

fn fingerprint_untracked_files(checkout: &Path, names: &[u8], fingerprint: &mut DefaultHasher) -> anyhow::Result<()> {
    let mut buffer = [0u8; 8192];
    for name in names.split(|byte| *byte == 0).filter(|name| !name.is_empty()) {
        #[cfg(unix)]
        let path = checkout.join(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(name));
        #[cfg(not(unix))]
        let path = checkout.join(std::str::from_utf8(name)?);
        let read_error = || format!("cannot read untracked checkout entry {}", path.display());
        let metadata = fs::symlink_metadata(&path).with_context(read_error)?;
        name.hash(fingerprint);
        if metadata.is_symlink() {
            fs::read_link(&path).with_context(read_error)?.hash(fingerprint);
        } else if metadata.is_file() {
            metadata.len().hash(fingerprint);
            let mut file = fs::File::open(&path).with_context(read_error)?;
            loop {
                let count = file.read(&mut buffer).with_context(read_error)?;
                if count == 0 {
                    break;
                }
                fingerprint.write(&buffer[..count]);
            }
        }
    }
    Ok(())
}

fn masked_tracked_inputs(checkout_root: &Path, fingerprint: &mut DefaultHasher) -> anyhow::Result<Option<String>> {
    let entries = git_output_bytes(checkout_root, &["ls-files", "-v", "-z", "--", "src", "awscli"])?;
    let mut first_masked = None;
    for entry in entries.split(|byte| *byte == 0).filter(|entry| entry.len() > 2 && entry[1] == b' ') {
        let marker = entry[0];
        let reason = if marker == b'S' {
            Some("is not materialized because the index marks it skip-worktree")
        } else if marker.is_ascii_lowercase() {
            Some("is hidden from status because the index marks it assume-unchanged")
        } else {
            None
        };
        let Some(reason) = reason else { continue };
        entry.hash(fingerprint);
        first_masked.get_or_insert_with(|| format!("{} {reason}", String::from_utf8_lossy(&entry[2..])));
    }
    Ok(first_masked)
}

fn read_checkout_state(checkout_root: &Path) -> anyhow::Result<CheckoutState> {
    let tracked_diff = git_output_bytes(checkout_root, &["diff", "--binary", "HEAD", "--"])?;
    let mut fingerprint = DefaultHasher::new();
    tracked_diff.hash(&mut fingerprint);
    let masked_tracked_input = masked_tracked_inputs(checkout_root, &mut fingerprint)?;
    let mut status = git_output(checkout_root, &["status", "--porcelain", "--untracked-files=all"])?;
    if status.lines().any(|line| line.starts_with("?? ")) {
        let names = git_output_bytes(checkout_root, &["ls-files", "--others", "--exclude-standard", "-z"])?;
        fingerprint_untracked_files(checkout_root, &names, &mut fingerprint)?;
    }
    // These directories are added to sys.path and scanned for rule and service-model data.
    // pip's package metadata is outside the imported packages. Python bytecode is read
    // from a separate cache prefix, so ordinary __pycache__ entries cannot affect sync.
    let ignored = git_output_bytes(
        checkout_root,
        &[
            "ls-files",
            "--others",
            "--ignored",
            "--exclude-standard",
            "-z",
            "--",
            "src",
            "awscli",
            ":(exclude,glob)src/cfn_lint.egg-info/**",
            ":(exclude,glob)**/__pycache__/*.pyc",
        ],
    )?;
    if !ignored.is_empty() {
        fingerprint_untracked_files(checkout_root, &ignored, &mut fingerprint)?;
        let name = ignored.split(|byte| *byte == 0).next().unwrap_or_default();
        status.push_str(&format!("!! {}\n", String::from_utf8_lossy(name)));
    }
    Ok(CheckoutState {
        head: git_output(checkout_root, &["rev-parse", "HEAD"])?.trim().to_string(),
        status,
        tags: git_output(checkout_root, &["tag", "--points-at", "HEAD", "--list"])?,
        masked_tracked_input,
        working_tree_fingerprint: fingerprint.finish(),
    })
}

pub(crate) fn read_python_version_assignment(
    path: &Path,
    assignment: &str,
    source_name: &str,
) -> anyhow::Result<String> {
    let contents = fs::read_to_string(path)
        .map_err(|error| anyhow::anyhow!("failed to read {source_name} version from {}: {error}", path.display()))?;
    let assigned_value = contents.lines().find_map(|line| {
        let value = line.trim().strip_prefix(assignment)?.trim_start().strip_prefix('=')?.trim();
        let quote = value.chars().next()?;
        if matches!(quote, '\'' | '"') { value.strip_prefix(quote)?.strip_suffix(quote) } else { None }
    });
    let assigned_value = assigned_value
        .ok_or_else(|| anyhow::anyhow!("cannot determine {source_name} version from {}", path.display()))?;
    anyhow::ensure!(!assigned_value.trim().is_empty(), "{source_name} version in {} is blank", path.display());
    Ok(assigned_value.to_string())
}

pub(crate) fn resolve_source_checkout(
    request: SourceCheckoutRequest<'_>,
    mode: SourceCheckoutMode,
) -> anyhow::Result<SourceCheckoutProvenance> {
    anyhow::ensure!(!request.release.trim().is_empty(), "{} release version is blank", request.display_name);
    anyhow::ensure!(!request.source_url.trim().is_empty(), "{} source URL is blank", request.display_name);
    let checkout_root = validate_checkout_root(request.checkout_root, request.display_name)?;
    let state = read_checkout_state(&checkout_root)?;
    anyhow::ensure!(
        state.masked_tracked_input.is_none(),
        "{} checkout {} cannot import every tracked source input: {}",
        request.display_name,
        checkout_root.display(),
        state.masked_tracked_input.as_deref().unwrap_or_default()
    );

    if mode == SourceCheckoutMode::Pinned {
        anyhow::ensure!(
            is_production_release(request.release),
            "{} pinned release '{}' must use X.Y.Z",
            request.display_name,
            request.release
        );
        require_exact_release_state(&checkout_root, request.release, request.display_name, &state)?;
    }
    let mut release_source = format!("{}@{}", request.source_url, request.release);
    if !is_production_release(request.release) || !state.is_clean() || !state.has_release_tag(request.release) {
        release_source.push_str(&format!("+git.{}", state.head));
        if !state.is_clean() {
            release_source.push_str(".dirty");
        }
    }

    Ok(SourceCheckoutProvenance {
        checkout_root,
        display_name: request.display_name.to_string(),
        release: request.release.to_string(),
        release_source,
        state,
    })
}

pub(crate) fn is_production_release(release: &str) -> bool {
    let parts: Vec<&str> = release.split('.').collect();
    parts.len() == 3 && parts.iter().all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

fn require_exact_release_state(
    checkout_root: &Path,
    release: &str,
    source_name: &str,
    state: &CheckoutState,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        state.has_release_tag(release),
        "{source_name} checkout {} is at commit {} but not exact release tag '{}' or 'v{}'",
        checkout_root.display(),
        state.head,
        release,
        release
    );
    anyhow::ensure!(
        state.masked_tracked_input.is_none(),
        "{source_name} checkout {} has a tracked input that is not safe for exact-release provenance: {}; use a complete checkout without sparse or hidden index entries",
        checkout_root.display(),
        state.masked_tracked_input.as_deref().unwrap_or_default()
    );
    anyhow::ensure!(
        state.status.trim().is_empty(),
        "{source_name} checkout {} has tracked or untracked changes; use a clean release checkout:\n{}",
        checkout_root.display(),
        state.status.lines().next().unwrap_or_default()
    );
    Ok(())
}

/// Require a clean checkout whose HEAD is tagged with the reported release.
///
/// Accepts both `X.Y.Z` and `vX.Y.Z` tag conventions. The version string alone
/// is insufficient provenance because projects commonly retain it on commits
/// made after a release.
pub fn require_exact_release_checkout(checkout: &Path, release: &str, source_name: &str) -> anyhow::Result<()> {
    anyhow::ensure!(!release.trim().is_empty(), "{source_name} release version is blank");
    let checkout_root = validate_checkout_root(checkout, source_name)?;
    let state = read_checkout_state(&checkout_root)?;
    require_exact_release_state(&checkout_root, release, source_name, &state)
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

    #[cfg(unix)]
    #[test]
    fn checkout_alias_resolves_to_the_verified_directory() {
        let checkout = temporary_repository("checkout-alias");
        let alias = checkout.with_extension("alias");
        std::os::unix::fs::symlink(&checkout, &alias).unwrap();
        let provenance = resolve_source_checkout(
            SourceCheckoutRequest { checkout_root: &alias, release: "1.2.3", display_name: "test", source_url: "test" },
            SourceCheckoutMode::Pinned,
        )
        .unwrap();
        fs::remove_file(alias).unwrap();
        assert_eq!(provenance.root(), fs::canonicalize(&checkout).unwrap());
        provenance.verify_unchanged().unwrap();
        fs::remove_dir_all(checkout).unwrap();
    }

    #[test]
    fn exact_clean_release_tag_is_accepted() {
        let checkout = temporary_repository("exact-tag");
        require_exact_release_checkout(&checkout, "1.2.3", "test source").unwrap();
        fs::remove_dir_all(checkout).unwrap();
    }

    #[test]
    fn manual_exact_release_records_declared_version() {
        let checkout = temporary_repository("manual-exact-tag");

        let provenance = resolve_source_checkout(
            SourceCheckoutRequest {
                checkout_root: &checkout,
                release: "1.2.3",
                source_url: "https://example.com/source",
                display_name: "test source",
            },
            SourceCheckoutMode::Manual,
        )
        .expect("manual mode should recognize an exact clean release");

        assert_eq!(provenance.release_source(), "https://example.com/source@1.2.3");
        fs::remove_dir_all(checkout).unwrap();
    }

    #[test]
    fn manual_dirty_checkout_records_commit_and_dirty_state() {
        let checkout = temporary_repository("manual-dirty");
        fs::write(checkout.join("source.txt"), "modified\n").unwrap();

        let provenance = resolve_source_checkout(
            SourceCheckoutRequest {
                checkout_root: &checkout,
                release: "1.2.3",
                source_url: "https://example.com/source",
                display_name: "test source",
            },
            SourceCheckoutMode::Manual,
        )
        .expect("manual mode should accept and identify a dirty checkout");

        assert_eq!(
            provenance.release_source(),
            format!("https://example.com/source@1.2.3+git.{}.dirty", provenance.state.head)
        );
        fs::remove_dir_all(checkout).unwrap();
    }

    #[test]
    fn nested_directory_is_rejected_as_checkout_root() {
        let checkout = temporary_repository("nested-root");
        let nested = checkout.join("nested");
        fs::create_dir(&nested).unwrap();

        let error = resolve_source_checkout(
            SourceCheckoutRequest {
                checkout_root: &nested,
                release: "1.2.3",
                source_url: "https://example.com/source",
                display_name: "test source",
            },
            SourceCheckoutMode::Manual,
        )
        .expect_err("a nested source directory must not inherit parent repository provenance");

        assert!(error.to_string().contains("pass the repository root"), "{error}");
        fs::remove_dir_all(checkout).unwrap();
    }

    #[test]
    fn checkout_state_change_is_detected() {
        let checkout = temporary_repository("state-change");
        let provenance = resolve_source_checkout(
            SourceCheckoutRequest {
                checkout_root: &checkout,
                release: "1.2.3",
                source_url: "https://example.com/source",
                display_name: "test source",
            },
            SourceCheckoutMode::Manual,
        )
        .unwrap();
        fs::write(checkout.join("source.txt"), "changed during sync\n").unwrap();

        let error = provenance.verify_unchanged().expect_err("changed checkout state must fail");

        assert!(error.to_string().contains("changed during synchronization"), "{error}");
        fs::remove_dir_all(checkout).unwrap();
    }

    #[test]
    fn dirty_checkout_content_change_is_detected() {
        let checkout = temporary_repository("dirty-content-change");
        fs::write(checkout.join("source.txt"), "dirty before sync\n").unwrap();
        let provenance = resolve_source_checkout(
            SourceCheckoutRequest {
                checkout_root: &checkout,
                release: "1.2.3",
                source_url: "https://example.com/source",
                display_name: "test source",
            },
            SourceCheckoutMode::Manual,
        )
        .unwrap();
        fs::write(checkout.join("source.txt"), "dirty changed during sync\n").unwrap();

        let error = provenance.verify_unchanged().expect_err("changed dirty contents must fail");

        assert!(error.to_string().contains("changed during synchronization"), "{error}");
        fs::remove_dir_all(checkout).unwrap();
    }

    #[test]
    fn editing_an_existing_untracked_source_during_sync_is_detected() {
        let checkout = temporary_repository("untracked-content-change");
        let source = checkout.join("new-extension.json");
        fs::write(&source, r#"{"type":"string"}"#).unwrap();
        let provenance = resolve_source_checkout(
            SourceCheckoutRequest {
                checkout_root: &checkout,
                release: "1.2.3",
                display_name: "test",
                source_url: "test",
            },
            SourceCheckoutMode::Manual,
        )
        .unwrap();
        fs::write(source, r#"{"type":"number"}"#).unwrap();

        let error = provenance.verify_unchanged().expect_err("the untracked source contents changed");

        assert!(error.to_string().contains("changed during synchronization"), "{error}");
        fs::remove_dir_all(checkout).unwrap();
    }

    #[test]
    fn ignored_package_inputs_cannot_receive_clean_release_provenance() {
        let checkout = temporary_repository("ignored-inputs");
        fs::create_dir_all(checkout.join(".git/info")).unwrap();
        fs::write(checkout.join(".git/info/exclude"), "*.json\n__pycache__/\nbuild/\n").unwrap();
        fs::create_dir_all(checkout.join("src/cfnlint/__pycache__")).unwrap();
        fs::create_dir_all(checkout.join("awscli/botocore/data")).unwrap();
        fs::create_dir_all(checkout.join("build")).unwrap();
        fs::write(checkout.join("build/test.json"), "{}").unwrap();
        fs::write(checkout.join("src/cfnlint/__pycache__/module.cpython-313.pyc"), []).unwrap();
        let request = || SourceCheckoutRequest {
            checkout_root: &checkout,
            release: "1.2.3",
            source_url: "test",
            display_name: "test",
        };
        resolve_source_checkout(request(), SourceCheckoutMode::Pinned).unwrap();
        for relative in ["src/cfnlint/extra.json", "awscli/botocore/data/example.json"] {
            let input = checkout.join(relative);
            fs::write(&input, "{}").unwrap();
            let error = resolve_source_checkout(request(), SourceCheckoutMode::Pinned).unwrap_err();
            assert!(error.to_string().contains(relative), "{error}");
            let manual = resolve_source_checkout(request(), SourceCheckoutMode::Manual).unwrap();
            assert!(manual.release_source().ends_with(".dirty"));
            fs::write(&input, "[]").unwrap();
            assert!(manual.verify_unchanged().is_err());
            fs::remove_file(input).unwrap();
        }
        fs::remove_dir_all(checkout).unwrap();
    }

    #[test]
    fn provenance_rejects_a_different_checkout_root() {
        let first = temporary_repository("provenance-first");
        let second = temporary_repository("provenance-second");
        let provenance = resolve_source_checkout(
            SourceCheckoutRequest {
                checkout_root: &first,
                release: "1.2.3",
                source_url: "https://example.com/source",
                display_name: "test source",
            },
            SourceCheckoutMode::Manual,
        )
        .unwrap();

        let error = provenance.verify_checkout_root(&second).expect_err("provenance must bind to one checkout");

        assert!(error.to_string().contains("provenance belongs to"), "{error}");
        fs::remove_dir_all(first).unwrap();
        fs::remove_dir_all(second).unwrap();
    }

    #[test]
    fn non_utf8_dirty_diff_is_fingerprinted() {
        let checkout = temporary_repository("non-utf8-diff");
        fs::write(checkout.join("source.txt"), b"caf\xe9\n").unwrap();
        let provenance = resolve_source_checkout(
            SourceCheckoutRequest {
                checkout_root: &checkout,
                release: "1.2.3",
                source_url: "https://example.com/source",
                display_name: "test source",
            },
            SourceCheckoutMode::Manual,
        )
        .expect("binary diff output must not require UTF-8");
        assert_eq!(
            provenance.release_source(),
            format!("https://example.com/source@1.2.3+git.{}.dirty", provenance.state.head)
        );
        fs::write(checkout.join("source.txt"), b"caf\xe8\n").unwrap();

        let error = provenance.verify_unchanged().expect_err("changed non-UTF-8 contents must fail");

        assert!(error.to_string().contains("changed during synchronization"), "{error}");
        fs::remove_dir_all(checkout).unwrap();
    }

    #[test]
    fn manual_checkout_beyond_release_records_commit() {
        let checkout = temporary_repository("manual-beyond-tag");
        commit(&checkout, "after release\n");

        let provenance = resolve_source_checkout(
            SourceCheckoutRequest {
                checkout_root: &checkout,
                release: "1.2.3",
                source_url: "https://example.com/source",
                display_name: "test source",
            },
            SourceCheckoutMode::Manual,
        )
        .expect("manual mode should accept an untagged local commit");

        assert_eq!(provenance.release(), "1.2.3");
        assert_eq!(
            provenance.release_source(),
            format!("https://example.com/source@1.2.3+git.{}", provenance.state.head)
        );
        fs::remove_dir_all(checkout).unwrap();
    }

    #[test]
    fn pinned_checkout_rejects_commit_beyond_release() {
        let checkout = temporary_repository("pinned-beyond-tag");
        commit(&checkout, "after release\n");

        let error = resolve_source_checkout(
            SourceCheckoutRequest {
                checkout_root: &checkout,
                release: "1.2.3",
                source_url: "https://example.com/source",
                display_name: "test source",
            },
            SourceCheckoutMode::Pinned,
        )
        .expect_err("pinned mode must reject an untagged commit");

        assert!(error.to_string().contains("not exact release tag"), "{error}");
        fs::remove_dir_all(checkout).unwrap();
    }

    #[test]
    fn pinned_checkout_rejects_non_production_version() {
        let checkout = temporary_repository("pinned-prerelease");

        let error = resolve_source_checkout(
            SourceCheckoutRequest {
                checkout_root: &checkout,
                release: "1.2.3-beta",
                source_url: "https://example.com/source",
                display_name: "test source",
            },
            SourceCheckoutMode::Pinned,
        )
        .expect_err("pinned mode must require X.Y.Z");

        assert!(error.to_string().contains("must use X.Y.Z"), "{error}");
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
    fn pinned_checkout_rejects_untracked_files_hidden_by_git_config() {
        let checkout = temporary_repository("hidden-untracked");
        let config_status = Command::new("git")
            .arg("-C")
            .arg(&checkout)
            .args(["config", "status.showUntrackedFiles", "no"])
            .status()
            .unwrap();
        assert!(config_status.success());
        fs::write(checkout.join("untracked.txt"), "must remain visible to pinned mode\n").unwrap();

        let error = require_exact_release_checkout(&checkout, "1.2.3", "test source").unwrap_err();

        assert!(error.to_string().contains("has tracked or untracked changes"), "{error}");
        fs::remove_dir_all(checkout).unwrap();
    }

    #[test]
    fn pinned_checkout_rejects_assume_unchanged_inputs() {
        let checkout = temporary_repository("assume-unchanged");
        let run = |arguments: &[&str]| {
            let status = Command::new("git").arg("-C").arg(&checkout).args(arguments).status().unwrap();
            assert!(status.success(), "git command failed: {arguments:?}");
        };
        fs::create_dir_all(checkout.join("src")).unwrap();
        fs::write(checkout.join("src/source.py"), "release\n").unwrap();
        run(&["add", "src/source.py"]);
        run(&["commit", "--quiet", "--amend", "--no-edit"]);
        run(&["tag", "--force", "v1.2.3"]);
        run(&["update-index", "--assume-unchanged", "src/source.py"]);
        fs::write(checkout.join("src/source.py"), "locally masked\n").unwrap();
        assert!(git_output(&checkout, &["status", "--porcelain", "--untracked-files=all"]).unwrap().is_empty());

        let request = || SourceCheckoutRequest {
            checkout_root: &checkout,
            release: "1.2.3",
            source_url: "test",
            display_name: "test",
        };
        for mode in [SourceCheckoutMode::Manual, SourceCheckoutMode::Pinned] {
            let error = resolve_source_checkout(request(), mode)
                .expect_err("source synchronization must reject hidden imported inputs");
            assert!(error.to_string().contains("assume-unchanged"), "{error}");
        }
        fs::remove_dir_all(checkout).unwrap();
    }

    #[test]
    fn pinned_checkout_rejects_unmaterialized_tracked_files() {
        let checkout = temporary_repository("sparse-release");
        fs::create_dir_all(checkout.join("awscli/botocore/data/athena")).unwrap();
        fs::write(checkout.join("awscli/botocore/data/athena/service-2.json"), "{}\n").unwrap();
        let run = |arguments: &[&str]| {
            let status = Command::new("git").arg("-C").arg(&checkout).args(arguments).status().unwrap();
            assert!(status.success(), "git command failed: {arguments:?}");
        };
        run(&["add", "."]);
        run(&["commit", "--quiet", "--amend", "--no-edit"]);
        run(&["tag", "--force", "v1.2.3"]);
        run(&["sparse-checkout", "init", "--no-cone"]);
        run(&["sparse-checkout", "set", "/source.txt"]);
        assert!(!checkout.join("awscli/botocore/data/athena/service-2.json").exists());
        assert!(git_output(&checkout, &["status", "--porcelain", "--untracked-files=all"]).unwrap().is_empty());

        let request = || SourceCheckoutRequest {
            checkout_root: &checkout,
            release: "1.2.3",
            source_url: "test",
            display_name: "test",
        };
        for mode in [SourceCheckoutMode::Manual, SourceCheckoutMode::Pinned] {
            let error = resolve_source_checkout(request(), mode)
                .expect_err("source synchronization must materialize every tracked imported input");
            assert!(error.to_string().contains("not materialized"), "{error}");
        }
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

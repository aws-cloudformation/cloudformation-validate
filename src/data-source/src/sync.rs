use anyhow::Context;
use data_source::{
    AWS_CLI_OPERATION_CATALOG_FILE, PreservedAwsCliCatalog, generate_all, generate_aws_cli_catalog,
    preserve_aws_cli_catalog, restore_aws_cli_catalog, sync_upstream_with_handwritten,
};
use log::{info, warn};
use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static STAGING_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let Some(config) = parse_args(env::args().skip(1))? else {
        print_usage();
        return Ok(());
    };

    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let layout = SyncLayout::from_manifest(&manifest)?;
    let catalog_step = prepare_catalog_step(&config, &layout.generated_dir)?;
    let rule_source_root = config.cfn_lint_root.to_str().ok_or_else(|| {
        anyhow::anyhow!("cfn-lint checkout path is not valid UTF-8: {}", config.cfn_lint_root.display())
    })?;
    let handwritten_dir = manifest.join("handwritten");

    run_staged_sync(&layout, |staged_upstream, staged_generated| {
        sync_upstream_with_handwritten(staged_upstream, &handwritten_dir, rule_source_root)?;
        generate_all(staged_upstream, staged_generated, &handwritten_dir)?;
        catalog_step.apply(staged_upstream, staged_generated)
    })?;

    info!("Sync and generation complete");
    Ok(())
}

#[derive(Debug)]
struct SyncConfig {
    cfn_lint_root: PathBuf,
    aws_cli_root: Option<PathBuf>,
}

fn parse_args(args: impl IntoIterator<Item = String>) -> anyhow::Result<Option<SyncConfig>> {
    let args = args.into_iter().collect::<Vec<_>>();
    let mut cfn_lint_root = None;
    let mut aws_cli_root = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--cfn-lint-root" => {
                index += 1;
                let path =
                    args.get(index).ok_or_else(|| anyhow::anyhow!("--cfn-lint-root requires a path argument"))?;
                cfn_lint_root = Some(PathBuf::from(path));
            }
            "--aws-cli-root" => {
                index += 1;
                let path = args.get(index).ok_or_else(|| anyhow::anyhow!("--aws-cli-root requires a path argument"))?;
                aws_cli_root = Some(PathBuf::from(path));
            }
            "--help" | "-h" => return Ok(None),
            other => anyhow::bail!("unknown argument {other:?}"),
        }
        index += 1;
    }

    Ok(Some(SyncConfig {
        cfn_lint_root: cfn_lint_root.ok_or_else(|| anyhow::anyhow!("--cfn-lint-root <DIR> is required"))?,
        aws_cli_root,
    }))
}

/// How the sync ends up with an AWS CLI operation catalog in staged generated data.
#[derive(Debug)]
enum CatalogStep {
    /// Derive a fresh catalog from the botocore models bundled in this AWS CLI checkout.
    Generate(PathBuf),
    /// Carry the existing catalog and its recorded AWS CLI release into the staged tree, dropping
    /// only the entries the freshly compiled schemas reject or define differently from the schemas
    /// the catalog records, and recording the freshly compiled schemas in their place.
    Restore(PreservedAwsCliCatalog),
}

impl CatalogStep {
    fn apply(self, staged_upstream: &Path, staged_generated: &Path) -> anyhow::Result<()> {
        match self {
            Self::Generate(aws_cli_root) => generate_aws_cli_catalog(staged_upstream, staged_generated, &aws_cli_root),
            Self::Restore(preserved) => restore_aws_cli_catalog(staged_generated, preserved),
        }
    }
}

fn prepare_catalog_step(config: &SyncConfig, generated_dir: &Path) -> anyhow::Result<CatalogStep> {
    anyhow::ensure!(config.cfn_lint_root.is_dir(), "cfn-lint checkout not found at {}", config.cfn_lint_root.display());
    if let Some(aws_cli_root) = &config.aws_cli_root {
        anyhow::ensure!(aws_cli_root.is_dir(), "AWS CLI checkout not found at {}", aws_cli_root.display());
        return Ok(CatalogStep::Generate(aws_cli_root.clone()));
    }

    let preserved = preserve_aws_cli_catalog(generated_dir)?.ok_or_else(|| {
        anyhow::anyhow!(
            "no AWS CLI operation catalog exists at generated/data/{AWS_CLI_OPERATION_CATALOG_FILE}; \
             pass --aws-cli-root <DIR> so sync can generate it"
        )
    })?;
    Ok(CatalogStep::Restore(preserved))
}

#[derive(Debug)]
struct SyncLayout {
    upstream_dir: PathBuf,
    generated_dir: PathBuf,
    staging_parent: PathBuf,
}

impl SyncLayout {
    fn from_manifest(manifest: &Path) -> anyhow::Result<Self> {
        let workspace_root = manifest
            .parent()
            .ok_or_else(|| anyhow::anyhow!("data-source manifest directory has no parent: {}", manifest.display()))?;
        Ok(Self {
            upstream_dir: manifest.join("upstream"),
            generated_dir: manifest.join("generated"),
            staging_parent: workspace_root.join("target").join("data-source-sync"),
        })
    }
}

#[derive(Debug)]
struct StagedSyncWorkspace {
    root: PathBuf,
    upstream_dir: PathBuf,
    generated_dir: PathBuf,
    upstream_backup: PathBuf,
    generated_backup: PathBuf,
}

impl StagedSyncWorkspace {
    fn create(parent: &Path) -> anyhow::Result<Self> {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create sync staging parent {}", parent.display()))?;
        let sequence = STAGING_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = parent.join(format!("run-{}-{sequence}", std::process::id()));
        fs::create_dir(&root)
            .with_context(|| format!("failed to create fresh sync staging root {}", root.display()))?;
        Ok(Self {
            upstream_dir: root.join("upstream"),
            generated_dir: root.join("generated"),
            upstream_backup: root.join("upstream.previous"),
            generated_backup: root.join("generated.previous"),
            root,
        })
    }

    fn remove(&self) -> anyhow::Result<()> {
        remove_directory_if_exists(&self.root)
            .with_context(|| format!("failed to remove sync staging root {}", self.root.display()))
    }
}

#[derive(Debug)]
struct RetainedPublicationBackup {
    path: PathBuf,
    cleanup_error: std::io::Error,
}

#[derive(Debug)]
enum PublicationFailure {
    LiveUnchanged(String),
    LiveRestored(String),
    BackupRetained { message: String, backup: PathBuf },
}

impl PublicationFailure {
    fn retained_backup(&self) -> Option<&Path> {
        match self {
            Self::BackupRetained { backup, .. } => Some(backup),
            Self::LiveUnchanged(_) | Self::LiveRestored(_) => None,
        }
    }
}

impl std::fmt::Display for PublicationFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LiveUnchanged(message) | Self::LiveRestored(message) => formatter.write_str(message),
            Self::BackupRetained { message, backup } => {
                write!(formatter, "{message}; prior live directory remains at guarded backup {}", backup.display())
            }
        }
    }
}

impl std::error::Error for PublicationFailure {}

fn run_staged_sync<F>(layout: &SyncLayout, build_staged_tree: F) -> anyhow::Result<Vec<PathBuf>>
where
    F: FnOnce(&Path, &Path) -> anyhow::Result<()>,
{
    run_staged_sync_with(layout, build_staged_tree, publish_directory)
}

fn run_staged_sync_with<F, P>(layout: &SyncLayout, build_staged_tree: F, mut publish: P) -> anyhow::Result<Vec<PathBuf>>
where
    F: FnOnce(&Path, &Path) -> anyhow::Result<()>,
    P: FnMut(&Path, &Path, &Path) -> Result<Option<RetainedPublicationBackup>, PublicationFailure>,
{
    let staged = StagedSyncWorkspace::create(&layout.staging_parent)?;
    if let Err(error) = build_staged_tree(&staged.upstream_dir, &staged.generated_dir) {
        return match staged.remove() {
            Ok(()) => Err(error.context("staged synchronization failed; live generated data was not changed")),
            Err(cleanup_error) => Err(error.context(format!(
                "staged synchronization failed; live generated data was not changed; staging cleanup also failed: \
                 {cleanup_error:#}"
            ))),
        };
    }

    let mut retained_backup_paths = Vec::new();
    match publish(&staged.generated_dir, &layout.generated_dir, &staged.generated_backup) {
        Ok(Some(retained)) => {
            warn!(
                "Published generated data but could not remove guarded backup {}: {}",
                retained.path.display(),
                retained.cleanup_error
            );
            retained_backup_paths.push(retained.path);
        }
        Ok(None) => {}
        Err(error) => {
            if error.retained_backup().is_some() {
                return Err(anyhow::Error::new(error).context("failed to publish staged generated data"));
            }
            return match staged.remove() {
                Ok(()) => Err(anyhow::Error::new(error).context("failed to publish staged generated data")),
                Err(cleanup_error) => Err(anyhow::Error::new(error).context(format!(
                    "failed to publish staged generated data; staging cleanup also failed: {cleanup_error:#}"
                ))),
            };
        }
    }

    match publish(&staged.upstream_dir, &layout.upstream_dir, &staged.upstream_backup) {
        Ok(Some(retained)) => {
            warn!(
                "Published the optional upstream cache but could not remove guarded backup {}: {}",
                retained.path.display(),
                retained.cleanup_error
            );
            retained_backup_paths.push(retained.path);
        }
        Ok(None) => {}
        Err(error) => {
            if error.retained_backup().is_some() {
                return Err(anyhow::Error::new(error)
                    .context("generated data was published, but the optional upstream cache could not be restored"));
            }
            warn!("Generated data was published, but the optional upstream cache was not replaced: {error}");
        }
    }

    if retained_backup_paths.is_empty()
        && let Err(error) = staged.remove()
    {
        warn!("Sync outputs were published, but staging cleanup failed: {error:#}");
    }
    Ok(retained_backup_paths)
}

fn publish_directory(
    staged: &Path,
    live: &Path,
    backup: &Path,
) -> Result<Option<RetainedPublicationBackup>, PublicationFailure> {
    publish_directory_with(staged, live, backup, |from, to| fs::rename(from, to), |path| fs::remove_dir_all(path))
}

fn publish_directory_with<R, C>(
    staged: &Path,
    live: &Path,
    backup: &Path,
    mut rename: R,
    mut remove_dir_all: C,
) -> Result<Option<RetainedPublicationBackup>, PublicationFailure>
where
    R: FnMut(&Path, &Path) -> std::io::Result<()>,
    C: FnMut(&Path) -> std::io::Result<()>,
{
    if !staged.is_dir() {
        return Err(PublicationFailure::LiveUnchanged(format!(
            "staged directory does not exist: {}",
            staged.display()
        )));
    }
    if backup.exists() {
        return Err(PublicationFailure::LiveUnchanged(format!(
            "publication backup path already exists: {}",
            backup.display()
        )));
    }

    let had_live_directory = live.exists();
    if had_live_directory && let Err(error) = rename(live, backup) {
        return Err(PublicationFailure::LiveUnchanged(format!(
            "failed to move live directory {} to guarded backup {}: {error}",
            live.display(),
            backup.display()
        )));
    }

    if let Err(publish_error) = rename(staged, live) {
        if !had_live_directory {
            return Err(PublicationFailure::LiveUnchanged(format!(
                "failed to move staged directory {} to {}: {publish_error}",
                staged.display(),
                live.display()
            )));
        }
        return match rename(backup, live) {
            Ok(()) => Err(PublicationFailure::LiveRestored(format!(
                "failed to move staged directory {} to {}: {publish_error}; prior live directory was restored",
                staged.display(),
                live.display()
            ))),
            Err(restore_error) => Err(PublicationFailure::BackupRetained {
                message: format!(
                    "failed to move staged directory {} to {}: {publish_error}; failed to restore live directory {}: \
                     {restore_error}",
                    staged.display(),
                    live.display(),
                    live.display()
                ),
                backup: backup.to_path_buf(),
            }),
        };
    }

    if had_live_directory && let Err(cleanup_error) = remove_dir_all(backup) {
        return Ok(Some(RetainedPublicationBackup { path: backup.to_path_buf(), cleanup_error }));
    }
    Ok(None)
}

fn remove_directory_if_exists(directory: &Path) -> anyhow::Result<()> {
    fs::remove_dir_all(directory)
        .or_else(|error| if error.kind() == ErrorKind::NotFound { Ok(()) } else { Err(error) })
        .with_context(|| format!("failed to remove directory {}", directory.display()))
}

fn print_usage() {
    eprintln!(
        "Usage: cargo run -p cloudformation-validate-data-source --features maintenance --example sync -- --cfn-lint-root <DIR> [--aws-cli-root <DIR>]

Refreshes all upstream sources in an isolated staging tree, records their versions,
and atomically publishes a complete generated tree. With --aws-cli-root, the AWS CLI
operation catalog is regenerated from that checkout's bundled botocore models as the
final step; without it, the existing catalog and its recorded AWS CLI release are
carried into the new tree, dropping only the adapters and mappings the refreshed
compiled schemas reject or define differently than the existing compiled schemas.

Options:
  --cfn-lint-root <DIR>         Path to cfn-lint repo (required)
  --aws-cli-root <DIR>          Path to a local aws-cli checkout (optional)
  -h, --help                    Show this help"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::cell::Cell;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIRECTORY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    const EXISTING_CATALOG: &[u8] = br#"{
        "format_version": 1,
        "adapters": [{
            "service": "s3", "operation": "CreateBucket", "cfn_type": "AWS::S3::Bucket", "phase": "create",
            "mappings": [{"source": "Bucket", "target": "BucketName", "unrepresentable": {"enum": ["legacy"]}}]
        }],
        "source": {"aws_cli_version": "2.36.43", "compiled_schemas_sha256": "0000000000000000000000000000000000000000000000000000000000000000", "compiled_type_count": 1}
    }"#;
    const EXISTING_MANIFEST: &[u8] = br#"{
  "cfn_lint_version": "https://github.com/aws-cloudformation/cfn-lint@1.54.0",
  "resource_schema_version": "https://github.com/aws-cloudformation/resource-provider-enhanced-schemas@2026-08-07T18:20:13Z",
  "aws_cli_version": "https://github.com/aws/aws-cli@2.36.43"
}
"#;
    const REFRESHED_SYNC_MANIFEST: &[u8] = br#"{
  "cfn_lint_version": "https://github.com/aws-cloudformation/cfn-lint@1.61.0",
  "resource_schema_version": "https://github.com/aws-cloudformation/resource-provider-enhanced-schemas@2026-12-01T18:13:08Z"
}
"#;
    const REFRESHED_MANIFEST: &str = r#"{
  "cfn_lint_version": "https://github.com/aws-cloudformation/cfn-lint@1.61.0",
  "resource_schema_version": "https://github.com/aws-cloudformation/resource-provider-enhanced-schemas@2026-12-01T18:13:08Z",
  "aws_cli_version": "https://github.com/aws/aws-cli@2.36.43"
}
"#;
    const SCHEMAS_WITH_WRITABLE_BUCKET_NAME: &[u8] =
        br#"{"AWS::S3::Bucket": {"properties": {"BucketName": {}}, "read_only_properties": [], "primary_identifier": ["BucketName"]}}"#;
    const SCHEMAS_WITH_READ_ONLY_BUCKET_NAME: &[u8] =
        br#"{"AWS::S3::Bucket": {"properties": {"BucketName": {}}, "read_only_properties": ["BucketName"], "primary_identifier": ["BucketName"]}}"#;
    const SCHEMAS_WITH_BOUNDED_BUCKET_NAME: &[u8] =
        br#"{"AWS::S3::Bucket": {"properties": {"BucketName": {"max_length": 63}}, "read_only_properties": [], "primary_identifier": ["BucketName"]}}"#;
    /// `EXISTING_CATALOG` without its only mapping, in the generator's format.
    const EXISTING_CATALOG_WITHOUT_BUCKET_NAME_MAPPING: &[u8] = br#"{
 "format_version": 1,
 "adapters": [
  {
   "service": "s3",
   "operation": "CreateBucket",
   "cfn_type": "AWS::S3::Bucket",
   "phase": "create",
   "mappings": []
  }
 ],
 "source": {
  "aws_cli_version": "2.36.43",
  "compiled_schemas_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "compiled_type_count": 1
 }
}
"#;

    /// `catalog` recording `schemas` as the compiled schemas it was last valid against.
    fn attesting(catalog: &[u8], schemas: &[u8]) -> Vec<u8> {
        let digest: String = Sha256::digest(schemas).iter().map(|byte| format!("{byte:02x}")).collect();
        String::from_utf8(catalog.to_vec())
            .expect("fixture is UTF-8")
            .replace(
                r#""compiled_schemas_sha256": "0000000000000000000000000000000000000000000000000000000000000000""#,
                &format!(r#""compiled_schemas_sha256": "{digest}""#),
            )
            .into_bytes()
    }

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(label: &str) -> Self {
            let sequence = TEST_DIRECTORY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("data-source-sync-{label}-{}-{sequence}", std::process::id()));
            fs::create_dir_all(&path).expect("test directory is writable");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_file(path: &Path, contents: &[u8]) {
        fs::create_dir_all(path.parent().expect("test file has a parent")).expect("parent is writable");
        fs::write(path, contents).expect("test file is writable");
    }

    fn directory_snapshot(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        fn collect(root: &Path, directory: &Path, files: &mut BTreeMap<PathBuf, Vec<u8>>) {
            let mut entries = fs::read_dir(directory)
                .expect("directory is readable")
                .map(|entry| entry.expect("entry is readable"))
                .collect::<Vec<_>>();
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                let path = entry.path();
                if path.is_dir() {
                    collect(root, &path, files);
                } else {
                    files.insert(
                        path.strip_prefix(root).expect("path is below root").to_path_buf(),
                        fs::read(path).expect("file is readable"),
                    );
                }
            }
        }

        let mut files = BTreeMap::new();
        if root.is_dir() {
            collect(root, root, &mut files);
        }
        files
    }

    fn test_layout(root: &Path) -> SyncLayout {
        SyncLayout {
            upstream_dir: root.join("data-source").join("upstream"),
            generated_dir: root.join("data-source").join("generated"),
            staging_parent: root.join("target").join("data-source-sync"),
        }
    }

    fn run_staged_sync_with_cleanup_failure(layout: &SyncLayout, cleanup_failure_live: &Path) -> Vec<PathBuf> {
        run_staged_sync_with(
            layout,
            |staged_upstream, staged_generated| {
                write_file(&staged_upstream.join("replacement.json"), b"upstream replacement\n");
                write_file(&staged_generated.join("replacement.json"), b"generated replacement\n");
                Ok(())
            },
            |staged, live, backup| {
                let cleanup_must_fail = live == cleanup_failure_live;
                publish_directory_with(
                    staged,
                    live,
                    backup,
                    |from, to| fs::rename(from, to),
                    |path| {
                        if cleanup_must_fail {
                            Err(std::io::Error::other("injected cleanup failure"))
                        } else {
                            fs::remove_dir_all(path)
                        }
                    },
                )
            },
        )
        .expect("publication succeeds despite retained backup")
    }

    #[test]
    fn staged_build_failure_leaves_live_generated_directory_byte_identical() {
        let root = TestDirectory::new("build-failure");
        let layout = test_layout(root.path());
        write_file(&layout.generated_dir.join("data").join("baseline.json"), b"baseline\n");
        let before = directory_snapshot(&layout.generated_dir);

        let error = run_staged_sync(&layout, |staged_upstream, staged_generated| {
            write_file(&staged_upstream.join("download.json"), b"partial\n");
            write_file(&staged_generated.join("data").join("partial.json"), b"partial\n");
            anyhow::bail!("injected generation failure")
        })
        .expect_err("staged build must fail");

        assert!(error.to_string().contains("live generated data was not changed"));
        assert_eq!(directory_snapshot(&layout.generated_dir), before);
    }

    #[test]
    fn failed_publication_rename_restores_live_backup() {
        let root = TestDirectory::new("publish-failure");
        let live = root.path().join("generated");
        let missing_staged = root.path().join("missing-staged");
        let backup = root.path().join("generated.previous");
        write_file(&live.join("data").join("baseline.json"), b"baseline\n");
        let before = directory_snapshot(&live);

        let error = publish_directory(&missing_staged, &live, &backup).expect_err("missing staged directory must fail");

        assert!(error.to_string().contains("staged directory does not exist"));
        assert_eq!(directory_snapshot(&live), before);
        assert!(!backup.exists());
    }

    #[test]
    fn second_publication_rename_failure_restores_live_backup() {
        let root = TestDirectory::new("second-rename-failure");
        let live = root.path().join("generated");
        let staged_inside_live = live.join("staged");
        let backup = root.path().join("generated.previous");
        write_file(&live.join("data").join("baseline.json"), b"baseline\n");
        write_file(&staged_inside_live.join("data").join("replacement.json"), b"replacement\n");
        let before = directory_snapshot(&live);

        let error = publish_directory(&staged_inside_live, &live, &backup)
            .expect_err("moving live must make the nested staged path unavailable");

        assert!(error.to_string().contains("failed to move staged directory"));
        assert!(error.to_string().contains("prior live directory was restored"));
        assert_eq!(directory_snapshot(&live), before);
        assert!(!backup.exists());
    }

    #[test]
    fn restoration_failure_retains_and_reports_guarded_backup() {
        let root = TestDirectory::new("restore-failure");
        let live = root.path().join("generated");
        let staged = root.path().join("staged");
        let backup = root.path().join("generated.previous");
        write_file(&live.join("data").join("baseline.json"), b"baseline\n");
        write_file(&staged.join("data").join("replacement.json"), b"replacement\n");
        let rename_attempts = Cell::new(0_u8);

        let error = publish_directory_with(
            &staged,
            &live,
            &backup,
            |from, to| {
                let attempt = rename_attempts.get();
                rename_attempts.set(attempt + 1);
                match attempt {
                    0 => fs::rename(from, to),
                    1 => Err(std::io::Error::other("injected publication failure")),
                    _ => Err(std::io::Error::other("injected restoration failure")),
                }
            },
            |path| fs::remove_dir_all(path),
        )
        .expect_err("publication and restoration must fail");

        assert_eq!(error.retained_backup(), Some(backup.as_path()));
        assert!(error.to_string().contains("injected restoration failure"));
        assert!(error.to_string().contains(backup.to_string_lossy().as_ref()));
        assert_eq!(fs::read(backup.join("data").join("baseline.json")).expect("backup is readable"), b"baseline\n");
        assert!(!live.exists());
        assert!(staged.exists());
    }

    #[test]
    fn backup_cleanup_failure_returns_retained_backup_details() {
        let root = TestDirectory::new("cleanup-failure");
        let live = root.path().join("generated");
        let staged = root.path().join("staged");
        let backup = root.path().join("generated.previous");
        write_file(&live.join("data").join("baseline.json"), b"baseline\n");
        write_file(&staged.join("data").join("replacement.json"), b"replacement\n");

        let retained = publish_directory_with(
            &staged,
            &live,
            &backup,
            |from, to| fs::rename(from, to),
            |_| Err(std::io::Error::other("injected cleanup failure")),
        )
        .expect("publication succeeds")
        .expect("cleanup failure retains backup details");

        assert_eq!(retained.path, backup);
        assert_eq!(retained.cleanup_error.to_string(), "injected cleanup failure");
        assert_eq!(
            fs::read(live.join("data").join("replacement.json")).expect("live data is readable"),
            b"replacement\n"
        );
        assert_eq!(fs::read(backup.join("data").join("baseline.json")).expect("backup is readable"), b"baseline\n");
    }

    #[test]
    fn generated_cleanup_failure_retains_reported_backup_after_staged_sync_returns() {
        let root = TestDirectory::new("generated-cleanup-failure");
        let layout = test_layout(root.path());
        write_file(&layout.generated_dir.join("baseline.json"), b"generated baseline\n");
        write_file(&layout.upstream_dir.join("baseline.json"), b"upstream baseline\n");

        let retained_backups = run_staged_sync_with_cleanup_failure(&layout, &layout.generated_dir);

        assert_eq!(retained_backups.len(), 1);
        let retained_backup = &retained_backups[0];
        assert_eq!(retained_backup.file_name().and_then(|name| name.to_str()), Some("generated.previous"));
        assert_eq!(
            fs::read(retained_backup.join("baseline.json")).expect("reported generated backup is readable"),
            b"generated baseline\n"
        );
        assert!(retained_backup.exists());
    }

    #[test]
    fn upstream_cleanup_failure_retains_reported_backup_after_staged_sync_returns() {
        let root = TestDirectory::new("upstream-cleanup-failure");
        let layout = test_layout(root.path());
        write_file(&layout.generated_dir.join("baseline.json"), b"generated baseline\n");
        write_file(&layout.upstream_dir.join("baseline.json"), b"upstream baseline\n");

        let retained_backups = run_staged_sync_with_cleanup_failure(&layout, &layout.upstream_dir);

        assert_eq!(retained_backups.len(), 1);
        let retained_backup = &retained_backups[0];
        assert_eq!(retained_backup.file_name().and_then(|name| name.to_str()), Some("upstream.previous"));
        assert_eq!(
            fs::read(retained_backup.join("baseline.json")).expect("reported upstream backup is readable"),
            b"upstream baseline\n"
        );
        assert!(retained_backup.exists());
    }

    #[test]
    fn successful_publication_replaces_only_generated_and_upstream_directories() {
        let root = TestDirectory::new("publish-success");
        let layout = test_layout(root.path());
        write_file(&layout.generated_dir.join("data").join("old.json"), b"old\n");
        write_file(&layout.upstream_dir.join("old.json"), b"old\n");
        let unrelated = root.path().join("data-source").join("handwritten").join("keep.json");
        write_file(&unrelated, b"keep\n");

        let retained_backups = run_staged_sync(&layout, |staged_upstream, staged_generated| {
            write_file(&staged_upstream.join("schemas").join("source.json"), b"source\n");
            write_file(&staged_generated.join("data").join("source_versions.json"), b"versions\n");
            write_file(&staged_generated.join("data").join("aws_cli_operation_catalog.json"), b"catalog\n");
            write_file(&staged_generated.join("schema-validator").join("compiled_schemas.json"), b"schemas\n");
            Ok(())
        })
        .expect("publication succeeds");

        assert!(retained_backups.is_empty());

        assert_eq!(
            directory_snapshot(&layout.generated_dir).keys().cloned().collect::<Vec<_>>(),
            [
                PathBuf::from("data/aws_cli_operation_catalog.json"),
                PathBuf::from("data/source_versions.json"),
                PathBuf::from("schema-validator/compiled_schemas.json")
            ]
        );
        assert_eq!(fs::read(&unrelated).expect("unrelated file is readable"), b"keep\n");
        assert!(!layout.generated_dir.join("data").join("old.json").exists());
    }

    #[test]
    fn catalog_preflight_failure_occurs_before_staging_or_live_changes() {
        let root = TestDirectory::new("preflight-failure");
        let layout = test_layout(root.path());
        let cfn_lint_root = root.path().join("cfn-lint");
        fs::create_dir_all(&cfn_lint_root).expect("cfn-lint fixture is writable");
        write_file(&layout.generated_dir.join("data").join(AWS_CLI_OPERATION_CATALOG_FILE), b"not-json\n");
        let before = directory_snapshot(&layout.generated_dir);
        let config = SyncConfig { cfn_lint_root, aws_cli_root: None };

        let error =
            prepare_catalog_step(&config, &layout.generated_dir).expect_err("invalid catalog must fail preflight");

        assert!(error.to_string().contains("cannot be preserved"));
        assert_eq!(directory_snapshot(&layout.generated_dir), before);
        assert!(!layout.staging_parent.exists());
    }

    #[test]
    fn missing_catalog_fails_clearly_before_staging_or_live_changes() {
        let root = TestDirectory::new("missing-catalog");
        let layout = test_layout(root.path());
        let cfn_lint_root = root.path().join("cfn-lint");
        fs::create_dir_all(&cfn_lint_root).expect("cfn-lint fixture is writable");
        write_file(&layout.generated_dir.join("data").join("source_versions.json"), EXISTING_MANIFEST);
        let before = directory_snapshot(&layout.generated_dir);
        let config = SyncConfig { cfn_lint_root, aws_cli_root: None };

        let error = prepare_catalog_step(&config, &layout.generated_dir).expect_err("missing catalog must fail");

        assert!(error.to_string().contains("no AWS CLI operation catalog exists"));
        assert!(error.to_string().contains("--aws-cli-root"));
        assert_eq!(directory_snapshot(&layout.generated_dir), before);
        assert!(!layout.staging_parent.exists());
    }

    #[test]
    fn explicit_aws_cli_root_generates_without_reading_the_existing_catalog() {
        let root = TestDirectory::new("explicit-root");
        let layout = test_layout(root.path());
        let cfn_lint_root = root.path().join("cfn-lint");
        let aws_cli_root = root.path().join("aws-cli");
        fs::create_dir_all(&cfn_lint_root).expect("cfn-lint fixture is writable");
        fs::create_dir_all(&aws_cli_root).expect("aws-cli fixture is writable");
        write_file(&layout.generated_dir.join("data").join(AWS_CLI_OPERATION_CATALOG_FILE), b"not-json\n");
        let config = SyncConfig { cfn_lint_root, aws_cli_root: Some(aws_cli_root.clone()) };

        let step = prepare_catalog_step(&config, &layout.generated_dir).expect("explicit root needs no catalog");

        assert!(matches!(step, CatalogStep::Generate(path) if path == aws_cli_root));
    }

    #[test]
    fn explicit_aws_cli_root_must_exist() {
        let root = TestDirectory::new("explicit-root-missing");
        let layout = test_layout(root.path());
        let cfn_lint_root = root.path().join("cfn-lint");
        fs::create_dir_all(&cfn_lint_root).expect("cfn-lint fixture is writable");
        let config = SyncConfig { cfn_lint_root, aws_cli_root: Some(root.path().join("absent")) };

        let error = prepare_catalog_step(&config, &layout.generated_dir).expect_err("absent checkout must fail");

        assert!(error.to_string().contains("AWS CLI checkout not found"));
    }

    /// Run a sync without `--aws-cli-root` whose staged generation produces `refreshed_schemas`,
    /// starting from a live tree that holds `EXISTING_CATALOG`, `EXISTING_MANIFEST` and the
    /// compiled schemas the catalog was derived against.
    fn sync_without_aws_cli_root(root: &TestDirectory, refreshed_schemas: &[u8]) -> SyncLayout {
        let layout = test_layout(root.path());
        let cfn_lint_root = root.path().join("cfn-lint");
        fs::create_dir_all(&cfn_lint_root).expect("cfn-lint fixture is writable");
        write_file(
            &layout.generated_dir.join("data").join(AWS_CLI_OPERATION_CATALOG_FILE),
            &attesting(EXISTING_CATALOG, SCHEMAS_WITH_WRITABLE_BUCKET_NAME),
        );
        write_file(&layout.generated_dir.join("data").join("source_versions.json"), EXISTING_MANIFEST);
        write_file(
            &layout.generated_dir.join("schema-validator").join("compiled_schemas.json"),
            SCHEMAS_WITH_WRITABLE_BUCKET_NAME,
        );
        let config = SyncConfig { cfn_lint_root, aws_cli_root: None };
        let catalog_step = prepare_catalog_step(&config, &layout.generated_dir).expect("existing catalog preserves");

        run_staged_sync(&layout, |staged_upstream, staged_generated| {
            write_file(&staged_upstream.join("schemas").join("source.json"), b"source\n");
            write_file(&staged_generated.join("data").join("source_versions.json"), REFRESHED_SYNC_MANIFEST);
            write_file(&staged_generated.join("schema-validator").join("compiled_schemas.json"), refreshed_schemas);
            catalog_step.apply(staged_upstream, staged_generated)
        })
        .expect("publication succeeds");
        layout
    }

    #[test]
    fn omitted_aws_cli_root_publishes_the_existing_catalog_and_provenance_byte_for_byte() {
        let root = TestDirectory::new("restore-catalog");

        let layout = sync_without_aws_cli_root(&root, SCHEMAS_WITH_WRITABLE_BUCKET_NAME);

        assert_eq!(
            fs::read(layout.generated_dir.join("data").join(AWS_CLI_OPERATION_CATALOG_FILE))
                .expect("published catalog is readable"),
            attesting(EXISTING_CATALOG, SCHEMAS_WITH_WRITABLE_BUCKET_NAME)
        );
        assert_eq!(
            fs::read_to_string(layout.generated_dir.join("data").join("source_versions.json"))
                .expect("published manifest is readable"),
            REFRESHED_MANIFEST
        );
        assert_eq!(
            fs::read(layout.generated_dir.join("schema-validator").join("compiled_schemas.json"))
                .expect("published schemas are readable"),
            SCHEMAS_WITH_WRITABLE_BUCKET_NAME
        );
    }

    #[test]
    fn omitted_aws_cli_root_drops_mappings_the_refreshed_schemas_reject() {
        let root = TestDirectory::new("restore-pruned-catalog");

        let layout = sync_without_aws_cli_root(&root, SCHEMAS_WITH_READ_ONLY_BUCKET_NAME);

        assert_eq!(
            fs::read(layout.generated_dir.join("data").join(AWS_CLI_OPERATION_CATALOG_FILE))
                .expect("published catalog is readable"),
            attesting(EXISTING_CATALOG_WITHOUT_BUCKET_NAME_MAPPING, SCHEMAS_WITH_READ_ONLY_BUCKET_NAME)
        );
        assert_eq!(
            fs::read_to_string(layout.generated_dir.join("data").join("source_versions.json"))
                .expect("published manifest is readable"),
            REFRESHED_MANIFEST
        );
    }

    #[test]
    fn omitted_aws_cli_root_drops_mappings_whose_property_definition_changed() {
        let root = TestDirectory::new("restore-redefined-catalog");

        let layout = sync_without_aws_cli_root(&root, SCHEMAS_WITH_BOUNDED_BUCKET_NAME);

        assert_eq!(
            fs::read(layout.generated_dir.join("data").join(AWS_CLI_OPERATION_CATALOG_FILE))
                .expect("published catalog is readable"),
            attesting(EXISTING_CATALOG_WITHOUT_BUCKET_NAME_MAPPING, SCHEMAS_WITH_BOUNDED_BUCKET_NAME)
        );
        assert_eq!(
            fs::read_to_string(layout.generated_dir.join("data").join("source_versions.json"))
                .expect("published manifest is readable"),
            REFRESHED_MANIFEST
        );
    }

    #[test]
    fn missing_argument_is_rejected_without_creating_paths() {
        let error = parse_args(Vec::<String>::new()).expect_err("missing required argument must fail");
        assert!(error.to_string().contains("--cfn-lint-root"));
    }
}

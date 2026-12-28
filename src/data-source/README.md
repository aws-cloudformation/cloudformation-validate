# data-source

Build-time pipeline that downloads CloudFormation resource provider schemas (with patches pre-applied) and derives
per-region resource-type data. It requires a local cfn-lint checkout to sync rule-source extensions, additional specs,
and rule-code data tables, then processes schemas and generates all validation artifacts consumed by engine crates at
compile time. Everything compiles into the binary - no runtime fetching.

## Commands

```bash
# Generate schema and rule artifacts from existing upstream data
cargo run -p cloudformation-validate-data-source --features maintenance --example generate

# Refresh schemas, cfn-lint data, and the AWS CLI operation catalog from the selected checkouts
cargo run -p cloudformation-validate-data-source --features maintenance --example sync -- --cfn-lint-root <cfn-lint-root> --aws-cli-root <aws-cli-root>
```

The examples require the `maintenance` feature, which enables dependencies used only by the data maintenance
pipeline. Before running `sync`, activate one Python virtual environment that contains the selected cfn-lint checkout
and, when `--aws-cli-root` is supplied, the selected AWS CLI checkout plus its dependencies. Both source trees are
loaded by path, but their third-party Python dependencies must resolve from that environment. For example, create or
activate a virtual environment, run `python3 -m pip install <cfn-lint-root> [<aws-cli-root>]`, then run the Cargo command;
or prepend an already prepared environment's `bin` directory with `PATH=/path/to/venv/bin:$PATH`.

`sync` downloads provider schemas from the verified release archive and the latest SAM schema from the SAM project's
`develop` branch. It extracts data from the supplied tool revisions and builds a complete set of
artifacts under repository-root `tmp/`. Once the schema and catalog checks succeed, it replaces `data-source/upstream/`
and `data-source/generated/`, which are used by subsequent builds. If you omit `--aws-cli-root`, the command
reuses and checks the previous AWS CLI catalog. `generate` reruns code generation from existing upstream data offline.

### Recover an interrupted local sync

If the process stops during preparation, the working tree still contains the previous data. Installation starts when
`sync` creates `previous/` inside the directory logged as `Preparing refresh in ...`. A forced termination during
installation can leave one of the two working-tree directories missing or at the previous revision. The prepared
directories and backups survive in that run's directory. Once the interrupted process has stopped, finish its
installation from the repository root before starting another sync or Cargo build. Set `refresh` to the exact run
directory printed by that process and run the following block in a shell.

```bash
refresh='tmp/manual-schema-sync/<timestamp-pid>'
(
  set -eu
  test -d "$refresh/previous"
  for name in upstream generated; do
    target="src/data-source/$name"
    if test -d "$refresh/$name"; then
      if test -d "$target"; then
        test ! -e "$refresh/previous/$name"
        mv "$target" "$refresh/previous/$name"
      fi
      mv "$refresh/$name" "$target"
    fi
    test -d "$target"
  done
)
```

## Automated sync and patch release

`.github/workflows/data-sync.yml` runs every Monday and Thursday at 08:00 UTC. The default-branch run dispatches
from the latest production tag after confirming that the tag contains the current workflows, local actions, and build
version configuration and completed its production release successfully. The tagged run skips synchronization when a
candidate PR for the next patch is already open on the active release line. It reads the cfn-lint and AWS CLI versions from
`generated/data/source_versions.json`, checks out those exact tags, and passes `--pinned-source-releases` to the full
sync against that production release line. If an upstream schema conditional cannot be compiled, the workflow records
the reason and defers the update. The workflow makes up to three attempts when a schema download has a transient
network error, GitHub rate-limits access, or the provider release is being replaced. After three such failures
it logs the cause and defers the update until the next run. Invalid schema data, digest mismatches, provenance
errors, and local I/O errors fail the run immediately. A local sync returns a nonzero exit status for a failed download.
The workflow preserves the committed `lambda_runtimes.json` because its lifecycle
bands depend on the synchronization date. A local `sync` refreshes those bands with the other cfn-lint data.
The workflow fails if either pinned source changes during sync or if the pre-release generated diff
contains anything other than outputs derived from refreshed provider/SAM schemas. The AWS CLI operation catalog is the
one mixed-source output: the AWS CLI tag remains pinned while refreshed provider handler metadata can change which
CloudFormation resource and property each operation maps to. If only the schema publication timestamp, pruning report,
or catalog input digests change, the run finishes without opening a PR. When validation data changes, the workflow
records the refreshed provenance, bumps the patch version, and builds every release artifact. It opens one PR containing
the data, snapshots, and artifacts, and validates the completed PR head through the reusable validation workflow. If a run fails
after opening its PR, rerun only the failed jobs so it reuses the immutable candidate. Changes to this automation take
effect for tagged runs after the next successful production release includes the same automation definitions.

After the PR merges, `.github/workflows/data-sync-release.yml` checks hourly. It skips superseded releases before
retrieving expiring provenance, then verifies the immutable candidate, validated PR head, merge tree, and current
release-branch head recorded by the originating Data Sync run. Before tags exist, it verifies automation parity and
dispatches the Release workflow from protected `main` with the exact merge commit pinned as its source; a production
advance or protected-main automation change detected during verification is a successful no-op for the next hourly
check. For a partially published release, the monitor retries failed jobs in the original Release run.
GitHub retains the verified workflow revision, the pinned source commit, and the successful publication jobs.
If the release tag exists without a matching run, protected main can resume publication from the verified tagged commit.
Only completed `failure` and `timed_out` runs consume the three-attempt automatic retry
budget; cancelled, action-required, startup-failed, skipped, neutral, and stale runs stop for manual review without
consuming it. Beta releases are excluded, and unreleased minor-version work on `main` is unaffected.

`--cfn-lint-root` is required by `sync`. A local refresh applies the selected checkouts to the working tree.
A clean numeric release tag records the package version. Other revisions append `+git.<commit>` to the declared
version, with a `.dirty` suffix for local changes. For a publishable update, supply clean checkouts of the desired
cfn-lint and AWS CLI release tags so the resulting manifest contains reproducible production pins.

GitHub workflow dispatches pass `--pinned-source-releases`. That explicit mode requires each supplied checkout's
numeric X.Y.Z package version to match an X.Y.Z or vX.Y.Z tag at a clean `HEAD`. The scheduled workflow independently
verifies those pins and permits only schema-derived generated paths. Production release candidates must also carry
numeric release pins. The local integration test accepts release and revision-qualified pins in the three-field manifest.

The local rule-source sync extracts each JSON-schema extension's declared resource path, rule ID, and `all_matches`
setting. Ordinary fragments without an existing dedicated implementation are compiled at that exact target so nested
constraints retain their owner and diagnostic cardinality. Cross-resource `cfnGather` fragments without a dedicated
implementation remain in a separate generated artifact because they require template reference context rather than one
resource value.


### GetAtt provenance

The GetAtt additions extractor applies the selected cfn-lint checkout's checked-in `_all_property_types` and
`_exceptions` tables only to `upstream/schemas/`. Sync reads the archive and version asset IDs from one GitHub
release response, requires the version asset to have been uploaded after the archive, and verifies both downloads
against the SHA-256 digests in that response. It never reads cfn-lint's bundled, user, or machine schema cache. The resulting
`getatt_attributes.json` is therefore covered by the cfn-lint and resource-schema entries recorded together in
`source_versions.json`, using the package-declared cfn-lint version and the downloaded schema release.

### Stale mapping pruning

When a refreshed archive removes a resource type or property that a cfn-lint extension, GetAtt source table, provider
`propertyTransform`, or schema-dependent override still names, generation skips only that stale mapping and writes
`source`, `resource_type`, `mapping`, and `reason` to `generated/data/sync_pruning_report.json`. Each prune is also
logged. Invalid JSON, malformed references, unregistered rules, invalid transform values, and structurally invalid
targets still fail the sync.

### AWS CLI operation catalog

`generated/data/aws_cli_operation_catalog.json` is the adapter catalog that maps AWS CLI operations to CloudFormation
resource types for `validateAwsCliCommand`. It derives from AWS CLI botocore service models plus CloudFormation
provider handler metadata. Automated schema sync keeps the AWS CLI tag fixed and permits this file to change because
refreshed handler metadata can add, remove, or reclassify the resource-property side of a mapping; retaining the old
catalog would leave `validateAwsCliCommand` inconsistent with the compiled schemas. `sync` produces it as its final
step, after the provider schemas and compiled schemas exist. With `--aws-cli-root <DIR>` (a local aws-cli checkout whose
`awscli/` supplies botocore), `sync` runs `scripts/generate_aws_cli_catalog.py` and records the checkout's declared
release or local revision as `aws_cli_version` in `generated/data/source_versions.json`. Without it, `sync` keeps the committed
catalog, carries that version forward unchanged, and re-verifies its mappings
against the refreshed compiled schemas. Reuse requires every mapping to remain writable with the same property
schema and referenced definitions. If these constraints change, sync requests `--aws-cli-root` to rederive which
parameter values the API accepts. On an unrelated schema change, the catalog keeps its original source hashes
and records a digest of the verified mapping inputs so subsequent refreshes can reuse it. A repository that has
never generated a catalog must pass `--aws-cli-root`, because the build script embeds the catalog.

Besides the operation-to-type and parameter-to-property pairs, each mapping records the CloudFormation constraints
the API does not enforce at least as strictly (`unrepresentable`: API enum members CloudFormation rejects or the
CloudFormation enum when the API declares none, numeric bounds, string lengths, list and tag-map sizes, tag key/value
lengths, and the CloudFormation regex `pattern` paired with the anchored API pattern when the API declares a different
one), derived by comparing the botocore input shape against the compiled property schema. The runtime settles them per
value and skips synthesis for a command whose value CloudFormation would reject without the service being known to
reject it too.
Same-named inputs whose meaning differs from the CloudFormation property are excluded by the reviewed
`PROPERTY_SEMANTIC_DENYLIST` in the script. Pass `--aws-cli-root` after changing the generator's mapping rules or after
updating the AWS CLI checkout.


## Directory Structure

```
data-source/
├── src/                               # Pipeline crate: sync, process, codegen, and the embedded-data API
├── scripts/                           # Maintainer-run Python generators (AWS CLI operation catalog, cfn-lint data sync)
├── handwritten/                       # Manually authored data, checked in
├── upstream/                          # Raw data synced from external sources (not committed)
│   ├── schemas/                       # Downloaded CFN + SAM schemas (per resource type)
│   ├── providers/                     # Per-region type→hash maps (from the enhanced archive)
│   ├── extensions/                    # Rule-source extension files from the --cfn-lint-root checkout
│   ├── step_functions_statemachine.json  # Step Functions state machine schema from the rule source
│   └── getatt_additions.json          # Raw GetAtt additions, folded into generated/data/getatt_attributes.json
└── generated/                         # All processed/codegen output (never edit manually)
    ├── patched_schemas/               # Schemas with patches+extensions applied (not committed)
    ├── data/                          # Extracted metadata consumed by all engines
    ├── cel-rules/                     # CEL rule descriptors
    └── schema-validator/              # Compiled schemas plus targeted extension and gather-rule artifacts
```

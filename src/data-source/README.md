# data-source

Build-time pipeline that downloads CloudFormation resource provider schemas (with patches pre-applied) and derives
per-region resource-type data. It requires a local cfn-lint checkout to sync rule-source extensions, additional specs,
and rule-code data tables, then processes schemas and generates all validation artifacts consumed by engine crates at
compile time. Everything compiles into the binary - no runtime fetching.

## Commands

Run these commands from the `src/` Cargo workspace. For a full local refresh, select the desired revisions in
both tool checkouts and install them in the same active Python environment.

```bash
cfn_lint_root=/path/to/cfn-lint
aws_cli_root=/path/to/aws-cli
python3 -m pip install "$cfn_lint_root" "$aws_cli_root"
cargo run --locked -p cloudformation-validate-data-source --features maintenance --example sync -- \
  --cfn-lint-root "$cfn_lint_root" --aws-cli-root "$aws_cli_root"

# Generate schema and rule artifacts offline from the existing upstream data
cargo run --locked -p cloudformation-validate-data-source --features maintenance --example generate
```

`sync` downloads provider schemas from the verified release archive and the latest SAM schema from the SAM project's
`develop` branch. Set `GH_TOKEN` to use GitHub's authenticated API quota for provider release downloads.
It extracts data from the supplied tool revisions and builds a complete set of
artifacts under repository-root `tmp/`. Once the schema and catalog checks succeed, it replaces `data-source/upstream/`
and `data-source/generated/`, which are used by subsequent builds. The command above rebuilds the AWS CLI operation
catalog. Omitting `--aws-cli-root` reuses the existing catalog after verifying its mappings against the refreshed
schemas.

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

`.github/workflows/data-sync.yml` runs every Monday and Thursday at 08:00 UTC and on manual dispatch from
`main`. It dispatches Data Sync at the newest numeric production tag after publication succeeds. The generator,
validator, build configuration and tool pins all come from that tag. GitHub's workflow-file permissions require
the production workflow definitions to match `main` before the bot creates release refs. When definitions change,
publish a production release containing them to enable the updated automation. The run summary reports a deferral
while publication or workflow alignment is pending.

The tagged workflow reads the cfn-lint and AWS CLI versions from `generated/data/source_versions.json`, fetches
their exact release tags, verifies them with `--pinned-source-releases`, and refreshes provider schemas and the
latest SAM schema. It preserves the published Lambda runtime lifecycle bands. A local tool refresh recalculates
those bands for the sync date.

The workflow retries transient network failures while fetching the tool tags and installing Python dependencies.
It makes up to three schema download attempts for network errors, GitHub rate limits, or a provider release being
replaced. It records the reason and defers the update when those retries are exhausted or an unsupported
schema constraint cannot be isolated from a previously shipped resource definition. Invalid schema data, digest
mismatches, provenance errors and local I/O errors fail the run. A local sync returns a nonzero exit status
for a failed download.

A sync whose generated files match the checkout ends before the version bump. Any change to a
permitted generated file, including source metadata or a pruning report, triggers snapshot generation. If the
release is still current and there is no open PR for the next patch, the workflow increments the patch version,
builds the release artifacts and opens a PR against `release/<major>.<minor>`. CI validates the completed PR head.
If a run fails after opening its PR, rerun only the failed jobs to reuse that candidate.

After the PR merges, the hourly Data Sync Release workflow verifies that the merge contains the candidate and
artifacts validated by CI. It matches the candidate, PR head, version and target against the successful
provenance job in the originating tagged Data Sync run. Older runs use their original provenance artifact.
The monitor dispatches Release from protected `main` with the reviewed merge commit as its source. Recovery checks
workflow parity with `main` before creating either missing tag. Once the numeric release tag and the Go module tag
both point to the reviewed commit, the monitor can rerun failed publication jobs from that commit's Release run.

`--cfn-lint-root` is required by `sync`. A local refresh applies the selected checkouts to the working tree.
A clean numeric release tag records the package version. Other revisions append `+git.<commit>` to the declared
version, with a `.dirty` suffix for local changes. For a publishable update, supply clean checkouts of the desired
cfn-lint and AWS CLI release tags so the resulting manifest contains reproducible production pins. Pull request
validation and production release validation both check those pins.

GitHub workflow dispatches pass `--pinned-source-releases`. Each supplied checkout's numeric X.Y.Z package
version must match the committed manifest and an X.Y.Z or vX.Y.Z tag at a clean `HEAD`. Sparse checkouts and tracked files
hidden with index flags are rejected; every tracked source input must be materialized. The workflow also verifies the
resulting manifest against the selected release pins. Ignored files under the imported source trees
(`src/` and `awscli/`) also count as local changes. The extractor imports Python source directly and disregards
`__pycache__/*.pyc` and the cfn-lint installation’s package metadata.

The local rule-source sync extracts each JSON-schema extension's declared resource path, rule ID, and `all_matches`
setting. Ordinary fragments without an existing dedicated implementation are compiled at that exact target so nested
constraints retain their owner and diagnostic cardinality. Cross-resource `cfnGather` fragments without a dedicated
implementation remain in a separate generated artifact because they require template reference context rather than one
resource value.

The maintenance generator checks each dedicated rule against `handwritten/dedicated_extension_digests.json`.
Each SHA-256 covers the compact JSON array of that rule's complete entries, with object keys recursively sorted and
entries sorted by their compact JSON. Each entry includes the hash of its upstream rule module with normalized
line endings, so changes to preprocessing and resource-specific dispatch also require review. Only targets with
a `cases` entry use the dedicated implementation. Each case identifies a corpus template, logical ID, and diagnostic
property path. Workspace tests execute these cases against CEL and Rego independently, or against the schema
validator for E3717. The SAM transform owns the image-package conflict for SAM functions. Review the current rule
source and run the cases before accepting changed entries or a new digest.

### GetAtt provenance

The GetAtt additions extractor applies the selected cfn-lint checkout's checked-in `_all_property_types` and
`_exceptions` tables only to `upstream/schemas/`. Sync reads the archive and version asset IDs from one GitHub
release response, requires the version asset to have been uploaded after the archive, and verifies both downloads
against the SHA-256 digests in that response. It never reads cfn-lint's bundled, user, or machine schema cache. The resulting
`getatt_attributes.json` is therefore covered by the cfn-lint and resource-schema entries recorded together in
`source_versions.json`, using the package-declared cfn-lint version and the downloaded schema release.

### Stale mapping pruning

When a refreshed archive removes a resource type or property that a cfn-lint extension, GetAtt source table, or provider
`propertyTransform` still names, generation skips only that stale mapping and writes
`source`, `resource_type`, `mapping`, and `reason` to `generated/data/sync_pruning_report.json`. Each prune is also
logged. Invalid JSON, malformed references, unregistered rules, invalid transform values, and structurally invalid
targets still fail the sync.

The compiler records unrepresented resource-root assertions, conditionals and references in the same report.
The built-in custom resource retains its exact upstream catch-all for dynamic properties. Changes to this
catch-all require review. The compiler can omit a whole independent root conditional or `allOf` member
when the resource is new or the remaining schema preserves every shipped
constraint. New properties and named definitions can ship alongside that omission. A new resource with an
inseparable constraint remains a known type, with its schema and derived metadata deferred together.
An existing resource with an inseparable change defers the whole refresh.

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

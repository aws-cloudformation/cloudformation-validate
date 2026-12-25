# data-source

Build-time pipeline that downloads CloudFormation resource provider schemas (with patches pre-applied) and derives
per-region resource-type data. It requires a local cfn-lint checkout to sync rule-source extensions, additional specs,
and rule-code data tables, then processes schemas and generates all validation artifacts consumed by engine crates at
compile time. Everything compiles into the binary - no runtime fetching.

## Commands

```bash
# Generate schema and rule artifacts from existing upstream data
cargo run -p cloudformation-validate-data-source --features maintenance --example generate

# Refresh all upstream sources, then generate every output (cfn-lint root is required;
# --aws-cli-root, a local aws-cli checkout, also regenerates the AWS CLI operation catalog)
cargo run -p cloudformation-validate-data-source --features maintenance --example sync -- --cfn-lint-root <DIR> [--aws-cli-root <DIR>]
```

The examples require the `maintenance` feature, which enables dependencies used only by the data maintenance
pipeline. Before running `sync`, activate the Python virtual environment that contains the selected cfn-lint checkout,
or prepend that environment's `bin` directory to `PATH`. The `cfn-lint` command and Python package must both resolve
from that environment; for example, `PATH=/path/to/venv/bin:$PATH cargo run ...`.

`sync` is the complete schema/rule workflow: it clears `upstream/`, `generated/patched_schemas/`, and
`generated/data/` so no stale artifact survives, refreshes every upstream source, records source versions, and
generates all outputs. `generate` reruns code generation from the existing upstream data without network access.

## Automated sync and patch release

`.github/workflows/data-sync.yml` runs every Monday and Thursday at 08:00 UTC. The default-branch run dispatches
from the latest production tag after confirming that the tag contains the current workflows, local actions, and build
version configuration and completed its production release successfully. The tagged run skips synchronization when an
`automated/data-sync-*` PR is open; otherwise, it reads the source-qualified cfn-lint and AWS CLI versions from
`generated/data/source_versions.json`, checks out those exact tags, and runs the full sync against that production
release line. The workflow fails closed if either pinned source changes during sync or if the pre-release generated diff
contains anything other than outputs derived from refreshed provider/SAM schemas. The AWS CLI operation catalog is the
one mixed-source output: the AWS CLI tag remains pinned while refreshed provider handler metadata can change which
CloudFormation resource and property each operation maps to. A changed sync
receives the next patch version, builds every release artifact, opens one published PR containing the data, snapshots,
and artifacts, and directly validates the completed PR head through the reusable validation workflow. If a run fails
after opening its PR, rerun only the failed jobs so it reuses the immutable candidate. Changes to this automation take
effect for tagged runs after the next successful production release includes the same automation definitions.

After the PR merges, `.github/workflows/data-sync-release.yml` checks hourly. It verifies the immutable candidate,
validated PR head, merge tree, and current release-branch head recorded by the originating Data Sync run. Before tags
exist, it verifies automation parity and dispatches the Release workflow from protected `main` with the exact merge
commit pinned as its source. Once tags exist, publication retries still dispatch the protected `main` workflow only after
verifying that its automation files exactly match the reviewed merge commit; later automation drift therefore blocks a
resume instead of changing the in-progress release. Beta releases are excluded, and unreleased minor-version work on
`main` is unaffected.

`--cfn-lint-root` is required by `sync`, which fails before starting work when it is absent. A successful sync records
its source-qualified versions only after all source processing succeeds. Developers advance the cfn-lint or AWS CLI
pins by running this maintenance command with updated local checkouts and reviewing the complete generated diff;
GitHub workflow dispatches remain schema-only. Local cfn-lint and AWS CLI checkouts must be clean and have `HEAD`
exactly at the release tag reported by their package version (`X.Y.Z` or `vX.Y.Z`); sync fails before clearing generated
artifacts when either checkout is ahead of the tag or contains local changes.

The local rule-source sync extracts each JSON-schema extension's declared resource path, rule ID, and `all_matches`
setting. Ordinary fragments without an existing dedicated implementation are compiled at that exact target so nested
constraints retain their owner and diagnostic cardinality. Cross-resource `cfnGather` fragments without a dedicated
implementation remain in a separate generated artifact because they require template reference context rather than one
resource value.

### AWS CLI operation catalog

`generated/data/aws_cli_operation_catalog.json` is the adapter catalog that maps AWS CLI operations to CloudFormation
resource types for `validateAwsCliCommand`. It derives from AWS CLI botocore service models plus CloudFormation
provider handler metadata. Automated schema sync keeps the AWS CLI tag fixed and permits this file to change because
refreshed handler metadata can add, remove, or reclassify the resource-property side of a mapping; retaining the old
catalog would leave `validateAwsCliCommand` inconsistent with the compiled schemas. `sync` produces it as its final
step, after the provider schemas and compiled schemas exist. With `--aws-cli-root <DIR>` (a local aws-cli checkout whose
`awscli/` supplies botocore), `sync` runs `scripts/generate_aws_cli_catalog.py` and records the AWS CLI release it used
as `aws_cli_version` in
`generated/data/source_versions.json`. Without it, `sync` keeps the committed catalog and re-verifies its mappings
against the refreshed compiled schemas, failing with a request for `--aws-cli-root` if any mapped property no longer
exists or became read-only. A repository that has never generated a catalog must pass `--aws-cli-root`, because the
build script embeds the catalog.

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

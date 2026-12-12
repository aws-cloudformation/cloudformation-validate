# data-source

Build-time pipeline that downloads CloudFormation resource provider schemas (with patches pre-applied) and derives
per-region resource-type data. It requires a local cfn-lint checkout to sync rule-source extensions, additional specs,
and rule-code data tables, then processes schemas and generates all validation artifacts consumed by engine crates at
compile time. Everything compiles into the binary - no runtime fetching.

## Commands

```bash
# Generate schema and rule artifacts from existing upstream data
cargo run -p cloudformation-validate-data-source --features maintenance --example generate

# Refresh all upstream sources in isolation, then publish every output atomically (cfn-lint root is required;
# --aws-cli-root, a local aws-cli checkout, also regenerates the AWS CLI operation catalog)
cargo run -p cloudformation-validate-data-source --features maintenance --example sync -- --cfn-lint-root <DIR> [--aws-cli-root <DIR>]
```

The examples require the `maintenance` feature, which enables dependencies used only by the data maintenance
pipeline. `sync` is the complete schema/rule workflow. It creates same-filesystem `upstream/` and `generated/` staging
trees under the workspace target directory, refreshes every upstream source, records source versions, and generates and
verifies all outputs there. Only a complete staged `generated/` tree is published. Publication moves the prior live tree
to a guarded backup. If installing the staged tree fails and restoration succeeds, the live tree remains byte-identical.
If restoration itself fails, the sync fails without deleting the guarded backup and reports its path for recovery. A
backup-cleanup failure after successful publication is reported separately, and the staging run containing that guarded
backup is retained so the reported path remains recoverable after the sync returns. Source, generation, and catalog
failures occur before publication and leave the live generated tree byte-identical.
`generate` reruns code generation from the existing upstream data without network access.

## Automated sync and patch release

`.github/workflows/data-sync.yml` runs daily at 08:00 UTC. The default-branch run dispatches the workflow from
the latest production tag after confirming that the tag contains the current workflow definitions and completed its
production release successfully. The tagged run skips synchronization when an `automated/data-sync-*` PR is open;
otherwise, it checks out current cfn-lint and AWS CLI `v2`, then runs the full sync against that production release
line. A changed sync receives the next patch version, builds every release artifact, opens one published PR containing
the data, snapshots, and artifacts, and directly validates the completed PR head through the reusable validation
workflow. If a run fails after opening its PR, rerun only the failed jobs so it reuses the immutable candidate. Changes
to this automation take effect for tagged runs after the next successful production release includes the same workflow
definitions.

After the PR merges, `.github/workflows/data-sync-release.yml` checks hourly. It verifies the immutable candidate and
validated PR head recorded by the originating Data Sync run, then dispatches the Release workflow from protected
`main` with the exact release-branch merge commit pinned as its source once every release precondition passes. Beta
releases are excluded, and unreleased minor-version work on `main` is unaffected.

`--cfn-lint-root` is required by `sync`, which fails before starting work when it is absent. A successful sync records
its source-qualified versions only after all source processing succeeds.

### AWS CLI operation catalog

`generated/data/aws_cli_operation_catalog.json` is the adapter catalog that maps AWS CLI operations to CloudFormation
resource types for `validateAwsCliCommand`. It derives from AWS CLI botocore service models plus CloudFormation
provider handler metadata, so `sync` produces it as its final staged step, after the provider schemas and compiled
schemas exist. With `--aws-cli-root <DIR>` (a local aws-cli checkout whose `awscli/` supplies botocore), `sync` runs
`scripts/generate_aws_cli_catalog.py`, verifies that every generated mapping targets a writable property of a compiled
type (and, for update adapters, not a primary identifier), and records the AWS CLI release it used as `aws_cli_version`
in `generated/data/source_versions.json`. Without it, `sync` carries the existing catalog into the staged tree and
reconciles it with the freshly compiled schemas: adapters whose resource type is no longer compiled, mappings whose
target is missing, read-only, or (for update adapters) a primary identifier, mappings generated as a reviewed rename
whose source parameter now has a same-named writable property (the generator would map onto that property first), and
mappings whose target property states a different contract than in the compiled schemas the catalog was last valid
against are dropped. The catalog names those schemas: its `source.compiled_schemas_sha256` is the SHA-256 of the
`compiled_schemas.json` it was generated against or last reconciled with, and the carry refuses to run unless the
existing tree's `compiled_schemas.json` has exactly that digest, because a comparison from any other baseline would miss
contract changes that happened in between. It also refuses when the catalog's `source.aws_cli_version` and the
manifest's `aws_cli_version` disagree. The contract is the part of the property definition the generator reads, after
resolving `ref_name` references: the value types as a set, enumerations, patterns, length, item-count and numeric
bounds, `required` and `additional_properties`, and the item, member and alternative schemas projected the same way; a
keyword the generator never reads, such as `format` or `description`, or the order of a `type` list, does not count as
a change. A `ref_name` to a definition that does not exist is part of the contract of any property, as the bare name.
The one exception is the item schema of a `Tags` list. To the generator a tag item, and each of its `any_of`/`one_of`
alternatives, conforms only when it states nothing but `type` (a type name or a list of type names), `properties` (an
object), `required` (a list of member names), `additional_properties` (a boolean) and `description`, or is a bare
`ref_name` to a definition that exists and conforms; the item itself may also state `any_of` and `one_of` as lists, an
alternative may not. The generator reads `type`, `properties`, `required` and `additional_properties` as not stated
when the value is `null`, `type` also when it is an empty list, `properties` and `required` also when it is any other
empty, zero or `false` value, and the item's `any_of` and `one_of` when it is `null` or any such value. A conforming
schema matches when it is not typed as something other than an object, requires no member besides `Key` and `Value`,
states both when it forbids additional members, and lets each of the two it states be a string; a schema stating
nothing therefore matches. The generator accepts the tag-map parameter when the item matches, at least one of its
`any_of` alternatives matches when it has any (the others are skipped), every `one_of` alternative conforms and
exactly one of them matches when it has any, counting one that states nothing, and the item, a single matching
`any_of` alternative and the matching `one_of` alternative state both `Key` and `Value` between them; two `any_of`
alternatives cannot supply one each. The carry cannot run that decision, so for a tag item it adds to the contract
above the names of every keyword the item or an alternative states that the generator does not read as written (a
`ref_name` that is not a name included), and every `any_of` and `one_of` alternative in order, including one that
states nothing. The five keywords are written twice, as `supported_keys` in `_key_value_tag_branch_match` of the
generator and as `TAG_ITEM_KEYWORDS` in `src/aws_cli_catalog.rs` (the two alternative keywords are
`TAG_ITEM_ALTERNATIVE_KEYWORDS` there), and a change to one must be made to the other. The carry drops a `Tags`
mapping whenever that contract differs, so it also drops one the generator would keep, whenever a refresh changes the
contract without changing the mapping fresh generation would derive. Examples, not a complete list: an `any_of` or
`one_of` alternative added, removed, reordered or reworded, or a whole `any_of` or `one_of` list added or removed,
while the generator's rule above still holds; `Key` or `Value` moved between the item and an alternative; `type`,
`required` or `additional_properties` added to or removed from the item where the generator accepts it either way; a
`type` or `additional_properties` that becomes `null`, a `type` that becomes an empty list, or `properties` or
`required` that becomes an empty value of another shape; and a change to an alternative of the `Tags` property other
than the list. For any property the carry also drops a mapping the generator would keep when a definition that states
nothing the generator reads, and that the property references, is removed. Each is a skip at runtime until
`--aws-cli-root` re-derives the catalog, never a kept mapping the generator would reject. Everything else, including
`ignored_inputs`, `unrepresentable` domains, and the rest of the `source` block, is kept as it was. An adapter is
removed only when its resource type is no longer compiled: one whose mappings were all dropped stays in the catalog with
`"mappings": []`, and the runtime then skips synthesis for every command of that operation. Fresh generation would not
emit such a create adapter: it accepts one only with at least one mapping when the operation name matches the resource
type, and otherwise with at least two that cover 30% of the operation's inputs. A delete adapter whose operation name
matches may carry none. The catalog does not record whether the name matched or how many inputs the operation has, so
the carry does not re-evaluate that decision. A catalog carried across an unchanged `compiled_schemas.json` is copied
byte-for-byte; otherwise the result records the digest and type count of the freshly compiled schemas as
`source.compiled_schemas_sha256` and `source.compiled_type_count`, so the next carry can prove its baseline, and is
re-verified and written in the generator's format. The other `source` keys describe the generation run and stay true
across a carry, which never re-derives what they describe: `aws_cli_version`, `botocore_version` and
`botocore_service_count` (the botocore models), and `provider_schemas_sha256` and `provider_type_count` (the provider
schemas the adapters' operations were chosen from, not the ones the carrying sync downloaded). A mapping onto a property
with a changed contract is dropped because its `unrepresentable` domain, or the absence of one, was computed against the
previous contract and only botocore can re-derive it; the runtime then skips a command that supplies the parameter
instead of skipping or reporting values under the wrong constraint. The `aws_cli_version` from the existing
`source_versions.json` is recorded in the refreshed manifest, because the botocore models the catalog derives from have
not changed. This cannot add mappings or adapters, choose different operations, or recompute `unrepresentable` domains;
pass `--aws-cli-root` (as the scheduled `data-sync` workflow does) to re-derive the catalog. A repository that has never
generated a catalog, whose catalog records no well-formed `compiled_schemas_sha256`, whose manifest does not record
`aws_cli_version` or records one the catalog does not derive from, whose existing `compiled_schemas.json` is missing or
is not the one the catalog records (restore the generated inputs that match, or regenerate), or whose existing compiled
schemas reject a mapping of its own catalog, must pass `--aws-cli-root`, because the build script embeds the catalog.
The `generate` example rewrites `compiled_schemas.json` in place and does not touch the catalog, so a `generate` run
that changes the bytes of `compiled_schemas.json` leaves the tree unattested: the next `sync` without `--aws-cli-root`
refuses until the matching `compiled_schemas.json` is restored or the catalog is regenerated.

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

### Extension fragment ownership

cfn-lint applies each schema extension fragment through a rule: the rule id names the finding, and the rule's keywords
(such as `Resources/AWS::Lambda::Function/Properties/Environment/Variables`) name the template locations whose value the
fragment validates. `scripts/sync_cfnlint_data.py` constructs every cfn-lint rule with its resource loader instrumented
and writes `upstream/cfnlint_extension_owners.json`: for each fragment, the SHA-256 of its canonical JSON and every
owning rule with its keywords and binding. The binding is `every_keyword` when the rule's JSON-schema base applies the
fragment at all of its keywords, and `rule_selected` when the rule loads the fragment itself and its code chooses where
it applies.

Every owner needs a reviewed decision in `handwritten/extension_ownership_decisions.json`. A decision pins the fragment's
`sha256` and the owner's `binding`, and partitions the owner's keywords into `targets` and `excluded_targets` (each
exclusion states a `reason`). Its `disposition` says how this project owns the check at the targets:

| Disposition | Meaning |
|-------------|---------|
| `dedicated_rule` | A hand-written rule reports the check under the owner's rule id. |
| `data_document` | Hand-written rules read the fragment as a data table; the extension sync extracts it as a data document. |
| `schema_evaluated` | Schema validation is to evaluate the fragment against the value at each target and report under the owner's rule id. |
| `not_enforced` | Nothing reports the check under the owner's rule id; the decision's `reason` says what is missing. |

Owners keep cfn-lint's own E, W, or I rule id; a fragment states a resource or semantic check, so it is never reported
under a Fatal id. `sync` fails, listing every violation, when the decisions and the extraction disagree:

- **unbound**: a synced fragment no rule loads or the inventory omits, an owner without a decision, or an owner's keyword
  that its decision neither binds nor excludes;
- **unsupported**: a `schema_evaluated` fragment the targeted evaluator's grammar cannot represent (an unsupported
  keyword, a `$ref`, or a schema shape rejected at its JSON pointer), a `schema_evaluated` target its provider schema
  does not describe, or a `data_document` decision that disagrees with how the sync extracts the fragment;
- **stale**: a decision whose fragment, owner, binding, `sha256`, or target no longer matches what cfn-lint ships;
- **multiply owned**: two owners that would both evaluate one fragment at the same target.

After a cfn-lint update fails the gate, review each reported fragment and owner, then update the decision, including its
`sha256`, before rerunning `sync`. A passing gate writes `generated/data/extension_ownership.json`: every fragment's
digest and each owner's whole decision (rule id, `binding`, disposition, `not_enforced` reason, `targets`, and
`excluded_targets` with their reasons), with owners sorted by rule id and both target lists sorted, so the generated
diff shows exactly how ownership changed.

Neither the decisions nor the plan are embedded. The build and the gate read both files strictly: a member name
repeated within one JSON object, an unknown field, `"reason": null`, or `"excluded_targets": []` is refused (an absent
reason or exclusion list is omitted, never spelled out). Every build fails on:

- either file repeating a member name;
- a plan that breaks an invariant of the plan the gate writes, such as unsorted or repeated owners, targets, or
  exclusions, a target or excluded target that does not parse, a target both bound and excluded, or one fragment
  content (`sha256`) certified under two fragment paths.

A build without the `maintenance` feature also fails on:

- decisions that break a rule the gate checks when it reads them, such as a repeated owner, fragment, or target, a
  blank or unparseable target or excluded target, a target both bound and excluded, a blank exclusion reason, or a
  reason on an owner that is not `not_enforced`;
- any difference in any field between the reviewed decisions and the plan.

A build with the `maintenance` feature prints those two failures as a warning and goes on, so that `sync` can read and
certify the edited decisions. Apart from JSON whitespace and the order of members within an object, the only decision
edits a build without the `maintenance` feature accepts without a new `sync` are changes to the order of fragments, of
owners within a fragment, or of the entries in `targets` or `excluded_targets`.

The build then derives the embedded targeted applications from the plan's `schema_evaluated` owners, their bound
targets, and `schema-validator/extensions.json`. Bindings, exclusions, and reasons are certified review records; they
never reach the applications.

The build cannot see the extraction. A decision and plan edited by hand to agree with each other while keeping every
invariant therefore still build until the next `sync` checks them against cfn-lint. Only `sync` may write
`generated/`; that ownership is what makes the plan a certification.

Fragments are never merged into a schema's own composition, so a compiled schema's root `allOf` and conditionals are
the provider's alone.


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
│   ├── getatt_additions.json          # Raw GetAtt additions, folded into generated/data/getatt_attributes.json
│   └── cfnlint_extension_owners.json  # Extension fragment digests and owning rules, checked by the ownership gate
└── generated/                         # All processed/codegen output (never edit manually)
    ├── patched_schemas/               # Schemas with patches applied (not committed)
    ├── data/                          # Extracted metadata consumed by all engines
    ├── cel-rules/                     # CEL rule descriptors
    └── schema-validator/              # Compiled schemas for schema-validator
```

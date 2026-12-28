#!/usr/bin/env python3
"""Generate large and pathological CloudFormation fixtures for robustness testing.

These templates are intentionally oversized or deeply structured so that parsing,
condition resolution, and rule evaluation can be exercised against their worst-case
shapes. They are used to confirm the validator stays bounded (no stack overflow,
no runaway evaluation) on adversarial input.

Fixtures produced:

    deep_nesting.json          one resource with a very deeply nested property value
    many_conditions.yaml       many interdependent conditions over shared inputs
    scenario_assignment_budget.yaml
                               bundled-schema composition at the exact 256-world
                               assignment boundary and one condition beyond it
    whole_properties_item_cardinality_stress.yaml
                               whole-Properties list cardinality with 17 independently
                               conditional members and scenario-product covering
    many_resources.yaml        a large number of independent resources
    cross_reference_fanout.yaml
                               500 resources with a dense resource-to-resource
                               reference graph
    cross_resource_scale.yaml  many resources sharing one primary identifier value
                               (worst case for pair-comparison rules)
    pathological_conditions.yaml  conditions with large dependency closures over
                               many shared parameters (worst case for the
                               satisfiability consistency check) - uses helper
                               group conditions so no Fn::And/Fn::Or exceeds the
                               CloudFormation arity limit of 10
    condition_fusion.yaml      many conditions layered over a few shared
                               pseudo-parameters, so the whole condition set is
                               connected through them (worst case for pairwise
                               condition-compatibility analysis)
    condition_chain_boundary.yaml  20 parameters, 40 acyclic chained conditions,
                               10 gated SNS resources, and nested Fn::If depth 2
                               in properties - the public CDK repro shape
    condition_chain_wide.yaml  73 parameters with the same 40-condition/10-resource
                               shape - the reported 73-parameter declaration
    combined_conditions.yaml   200 valid conditions combining recursive chains,
                               shared-input fusion, wide parameter closures,
                               opaque values, De Morgan nesting, Rules constraints,
                               and nested Fn::If resources
    independent_conditions_list_items.yaml
                               one Access Analyzer whose Tags list has 18 items,
                               each gated by its own Fn::If over AWS::NoValue
                               (2^18 joint presence assignments; schema has
                               maxItems and uniqueItems)
    independent_conditions_properties.yaml
                               one Lambda function with 16 optional top-level
                               properties, each gated by its own condition
    independent_conditions_object_keys.yaml
                               one Lambda function whose Environment.Variables
                               object has 16 optional keys
    independent_conditions_statements.yaml
                               one IAM role whose inline policy has 16 optional
                               statements (a joint consumer of the whole document)
    conditional_scenario_correctness.yaml
                               reachable alternatives and condition-aware list
                               cardinality, uniqueness, property presence, and
                               SnapStart checks
    yaml_alias_expansion.yaml  eight levels of nine YAML aliases that resolve to
                               9^8 scalars when aliases are copied (billion laughs)
    yaml_alias_expanded_depth.yaml
                               a small alias chain whose expanded nesting exceeds
                               the structural depth limit while its node count
                               remains below the expansion budget
    yaml_shared_sequence_aliases.yaml
                               shallow regional rollout lists reused by two schedules
    many_property_leaves.yaml  two resources whose list properties each hold 600
                               schema-constrained object leaves, one anchored by a
                               pseudo-parameter reference (per-leaf provenance
                               lookups must stay linear in the leaf count)

All content is synthetic and generic: no account IDs, ARNs, secrets, or any
sensitive or private data. Names are sequential placeholders.

The script is dependency-free and deterministic, so the committed fixtures are
fully reproducible. Run it from the workspace root:

    python3 resources/security/generate.py
"""

import itertools
from pathlib import Path

OUTPUT_DIR = Path(__file__).resolve().parent

# Depth of the nested property value. Deep enough that a naive recursive-descent
# parser would exhaust the thread stack (a few thousand frames), proving the
# parser walks iteratively, while the produced file stays far under the 10 MiB
# template size limit.
NESTING_DEPTH = 50000
# Independent base inputs the derived conditions are built from. Each derived
# condition is an And/Or over a distinct subset of these base conditions, so the
# conditions are genuinely varied and interdependent (through the base
# conditions they share) while every condition's satisfiability closure stays
# tiny. That keeps the validator's pairwise condition-compatibility analysis
# (quadratic in the number of conditions) fast even at CONDITION_TOTAL
# conditions. The solver's per-query iteration budget - the mitigation under
# test - is exercised directly by a focused unit test in the template-model
# crate, not by this end-to-end fixture.
CONDITION_BASE_VARS = 4
# Total number of conditions (independent bases + derived).
CONDITION_TOTAL = 200
# Number of resources in the scale fixtures.
RESOURCE_COUNT = 500
# Dense cross-resource graph: every policy references every topic. The split
# reaches the 500-resource template limit while keeping the generated file and
# repeated security-gate runtime bounded.
CROSS_REFERENCE_TOPIC_COUNT = 475
CROSS_REFERENCE_POLICY_COUNT = RESOURCE_COUNT - CROSS_REFERENCE_TOPIC_COUNT
CROSS_REFERENCE_EDGE_COUNT = CROSS_REFERENCE_TOPIC_COUNT * CROSS_REFERENCE_POLICY_COUNT

# Schema scenario-assignment fixture. The selected provider schema has a
# nine-way object composition. Eight independently conditional properties
# produce exactly 2^8 assignments; the ninth doubles that work and must produce
# a visible precision-loss advisory instead of an unproven schema finding.
SCENARIO_ASSIGNMENT_BOUNDARY_INPUTS = 8
SCENARIO_ASSIGNMENT_PROPERTIES = (
    "ManualSearchAIAgentConfiguration",
    "AnswerRecommendationAIAgentConfiguration",
    "SelfServiceAIAgentConfiguration",
    "EmailResponseAIAgentConfiguration",
    "EmailOverviewAIAgentConfiguration",
    "EmailGenerativeAnswerAIAgentConfiguration",
    "OrchestrationAIAgentConfiguration",
    "NoteTakingAIAgentConfiguration",
    "CaseSummarizationAIAgentConfiguration",
)

# Pathological-conditions fixture. Unlike many_conditions.yaml (tiny closures),
# every derived condition here is an And/Or over the SAME large set of base
# conditions, so each condition's dependency closure references many distinct
# parameters. The pairwise condition-compatibility analysis on the validate hot
# path issues a satisfiability query per condition pair, and each such query
# would otherwise enumerate the full cartesian product of those parameters'
# values (exponential in the parameter count) at every search leaf. This is the
# denial-of-service shape the satisfiability budget and parameter cap defend
# against: with the mitigation the validator returns the conservative
# "satisfiable" answer and stays bounded; without it the analysis runs for
# minutes. PATHOLOGICAL_BASE_VARS exceeds the per-query parameter cap so the cap
# engages, and the totals stay under the 200-condition / 10 MiB limits so the
# template is otherwise accepted.
#
# Helper/group conditions are used to split the 24 base conditions into groups
# of at most 10, preserving the full dependency closure while keeping every
# Fn::And/Fn::Or within CloudFormation's 2..10 arity limit.
PATHOLOGICAL_BASE_VARS = 24
PATHOLOGICAL_DERIVED = 80

# Condition-fusion fixture. Every condition here reaches one of only three shared
# inputs - partition, region, stage - so the whole condition set is connected
# through them. Deciding a condition pair by searching truth assignments over the
# connected set is exponential in the number of conditions, which is what made a
# real deployment template take over a minute per template and, repeated across
# an application's stacks, turned a build into a multi-hour stall. Searching the
# shared inputs instead costs a few dozen assignments regardless of how many
# conditions are layered on top, so the fixture must validate with its analysis
# fully completed rather than curtailed. Totals stay at the 200-condition
# CloudFormation maximum.
FUSION_PARTITIONS = ("aws", "aws-us-gov", "aws-cn", "aws-iso", "aws-iso-b")
FUSION_REGIONS = ("us-east-1", "us-west-2", "eu-west-1", "us-gov-west-1", "cn-north-1")
FUSION_STAGES = ("prod", "gamma", "beta", "dev")
FUSION_LAYERED = 186
FUSION_GATED_RESOURCES = 20

# Condition-chain boundary fixture. Matches the public CDK repro shape: acyclic
# chained conditions where each references prior conditions and a parameter.
CHAIN_BOUNDARY_PARAMS = 20
CHAIN_BOUNDARY_CONDITIONS = 40
CHAIN_BOUNDARY_RESOURCES = 10

# Condition-chain wide fixture. Same shape but with 73 parameters to cover the
# reported 73-parameter case and >2^20 parameter-space path.
CHAIN_WIDE_PARAMS = 73
CHAIN_WIDE_CONDITIONS = 40
CHAIN_WIDE_RESOURCES = 10

COMBINED_PARAMETER_COUNT = 73
COMBINED_CHAIN_CONDITIONS = 40
COMBINED_FUSION_CONDITIONS = 75
COMBINED_WIDE_PARAMETERS = 24
COMBINED_WIDE_CONDITIONS = 20
COMBINED_DEMORGAN_CONDITIONS = 20
COMBINED_RESOURCES = 20

# Many-property-leaves fixture. Two resources whose list properties hold
# MANY_LEAF_ITEM_COUNT schema-constrained object items each. Every item leaf is
# checked separately against the schema, and each check asks the model whether
# the value is authored from a pseudo parameter; the Glue table anchors one such
# reference so that lookup cannot be skipped for the whole resource. Per-leaf
# provenance must stay linear in the item count: resolving it through a copy of
# the whole resource made this shape quadratic, at roughly a second per 600
# columns for a table that deploys fine.
MANY_LEAF_ITEM_COUNT = 600
MANY_LEAF_PARTITION_KEY_COUNT = 5
MANY_LEAF_COLUMN_TYPES = ("string", "bigint", "double")

HEADER = "# Generated by resources/security/generate.py - do not edit by hand.\n"


def write(name: str, content: str) -> None:
    path = OUTPUT_DIR / name
    path.write_text(content)
    print(f"wrote {path} ({len(content)} bytes)")


def gen_deep_nesting() -> None:
    """One resource whose freeform-JSON property is nested NESTING_DEPTH deep.

    Built as a raw string (not via json.dumps) so the generator itself does not
    hit Python's recursion limit. AWS::SNS::Topic.DeliveryPolicy accepts an
    arbitrary JSON object, so the deep value is schema-legal and the fixture
    isolates parser/resolver stack behavior.
    """
    opening = '{"level":' * NESTING_DEPTH
    closing = "}" * NESTING_DEPTH
    deep_value = opening + '"leaf"' + closing
    template = (
        "{\n"
        '  "AWSTemplateFormatVersion": "2010-09-09",\n'
        '  "Description": "Fixture: a deeply nested property value. Generated; no sensitive data.",\n'
        '  "Resources": {\n'
        '    "DeeplyNested": {\n'
        '      "Type": "AWS::SNS::Topic",\n'
        '      "Properties": {\n'
        f'        "DeliveryPolicy": {deep_value}\n'
        "      }\n"
        "    }\n"
        "  }\n"
        "}\n"
    )
    write("deep_nesting.json", template)


def gen_many_conditions() -> None:
    """CONDITION_TOTAL interdependent conditions with tiny dependency closures.

    Base conditions test independent parameters. Each derived condition is an
    And/Or over a distinct subset of the base conditions, so the conditions are
    genuinely varied (many distinct expressions, not a couple repeated) and
    interdependent through the base conditions they share, yet every condition's
    satisfiability closure is just the handful of base conditions it references.
    This is a real many-condition workload that the validator resolves quickly.
    The solver's iteration budget is exercised directly by a unit test in the
    template-model crate.
    """
    lines = [
        HEADER,
        "AWSTemplateFormatVersion: '2010-09-09'",
        "Description: 'Fixture: many interdependent conditions. Generated; no sensitive data.'",
        "Parameters:",
    ]
    for i in range(CONDITION_BASE_VARS):
        lines.append(f"  Param{i:02d}:")
        lines.append("    Type: String")
        lines.append("    AllowedValues: ['yes', 'no']")
        lines.append("    Default: 'no'")

    lines.append("Conditions:")
    base_conditions = [f"Base{i:02d}" for i in range(CONDITION_BASE_VARS)]
    for i, name in enumerate(base_conditions):
        lines.append(f"  {name}: !Equals [!Ref Param{i:02d}, 'yes']")
    # Distinct And/Or expressions over every 2- and 3-element subset of the base
    # conditions. Cycling through these gives a varied, interdependent condition
    # set while keeping each closure to at most three base conditions.
    subsets = [
        subset
        for size in (2, 3)
        for subset in itertools.combinations(base_conditions, size)
    ]
    shapes = [(op, subset) for op in ("!And", "!Or") for subset in subsets]
    for offset in range(CONDITION_TOTAL - CONDITION_BASE_VARS):
        op, subset = shapes[offset % len(shapes)]
        operands = ", ".join(f"!Condition {c}" for c in subset)
        lines.append(f"  Derived{CONDITION_BASE_VARS + offset:03d}: {op} [{operands}]")

    # Gate a resource and an Fn::If on the last derived condition so the
    # validator runs satisfiability queries over an interdependent condition
    # during validation.
    gated_condition = f"Derived{CONDITION_TOTAL - 1:03d}"
    lines.append("Resources:")
    lines.append("  GatedTopic:")
    lines.append("    Type: AWS::SNS::Topic")
    lines.append(f"    Condition: {gated_condition}")
    lines.append("    Properties:")
    lines.append(f"      DisplayName: !If [{gated_condition}, 'enabled', 'disabled']")
    write("many_conditions.yaml", "\n".join(lines) + "\n")


def gen_scenario_assignment_budget() -> None:
    """Exercise exact and curtailed schema scenario-assignment analysis.

    Each configuration property is independently present or absent. The first
    resource reaches the exact assignment limit and must validate every world.
    The second resource reaches the same value-assignment boundary while its
    property-presence assignments are a strict projection of those worlds.
    Adding the ninth property exceeds the limit, so validation must report that
    analysis was curtailed without claiming a schema violation it did not prove.
    """
    if len(SCENARIO_ASSIGNMENT_PROPERTIES) != SCENARIO_ASSIGNMENT_BOUNDARY_INPUTS + 1:
        raise RuntimeError("scenario assignment fixture requires one property beyond the exact boundary")

    lines = [
        HEADER,
        "AWSTemplateFormatVersion: '2010-09-09'",
        "Description: 'Fixture: schema scenario assignment budget boundary. Generated; no sensitive data.'",
        "Parameters:",
    ]
    for index in range(len(SCENARIO_ASSIGNMENT_PROPERTIES)):
        lines.extend(
            [
                f"  Toggle{index:02d}:",
                "    Type: String",
                "    AllowedValues: ['yes', 'no']",
                "    Default: 'no'",
            ]
        )

    lines.append("Conditions:")
    for index in range(len(SCENARIO_ASSIGNMENT_PROPERTIES)):
        lines.append(f"  Use{index:02d}: !Equals [!Ref Toggle{index:02d}, 'yes']")

    lines.append("Resources:")
    resources = (
        ("ExactBoundaryAgent", SCENARIO_ASSIGNMENT_BOUNDARY_INPUTS),
        ("ExhaustedBudgetAgent", len(SCENARIO_ASSIGNMENT_PROPERTIES)),
    )
    for resource_name, property_count in resources:
        lines.extend(
            [
                f"  {resource_name}:",
                "    Type: AWS::Wisdom::AIAgent",
                "    Properties:",
                "      AssistantId: 00000000-0000-0000-0000-000000000000",
                "      Type: MANUAL_SEARCH",
                "      Configuration:",
            ]
        )
        for index, property_name in enumerate(SCENARIO_ASSIGNMENT_PROPERTIES[:property_count]):
            lines.append(f"        {property_name}: !If [Use{index:02d}, {{}}, !Ref AWS::NoValue]")

    lines.extend(
        [
            "  ProjectedBoundaryAgent:",
            "    Type: AWS::Wisdom::AIAgent",
            "    Properties:",
            "      AssistantId: 00000000-0000-0000-0000-000000000000",
            "      Type: MANUAL_SEARCH",
            "      Configuration:",
        ]
    )
    for index, property_name in enumerate(
        SCENARIO_ASSIGNMENT_PROPERTIES[: SCENARIO_ASSIGNMENT_BOUNDARY_INPUTS - 1]
    ):
        lines.append(f"        {property_name}: !If [Use{index:02d}, {{}}, !Ref AWS::NoValue]")
    lines.extend(
        [
            f"        {SCENARIO_ASSIGNMENT_PROPERTIES[SCENARIO_ASSIGNMENT_BOUNDARY_INPUTS - 1]}:",
            f"          Locale: !If [Use{SCENARIO_ASSIGNMENT_BOUNDARY_INPUTS - 1:02d}, en_US, fr_FR]",
        ]
    )

    write("scenario_assignment_budget.yaml", "\n".join(lines) + "\n")


def gen_many_resources() -> None:
    """RESOURCE_COUNT independent resources."""
    lines = [
        HEADER,
        "AWSTemplateFormatVersion: '2010-09-09'",
        "Description: 'Fixture: many independent resources. Generated; no sensitive data.'",
        "Resources:",
    ]
    for i in range(RESOURCE_COUNT):
        lines.append(f"  Topic{i:04d}:")
        lines.append("    Type: AWS::SNS::Topic")
    write("many_resources.yaml", "\n".join(lines) + "\n")


def gen_whole_properties_item_cardinality_stress() -> None:
    """Exercise whole-Properties cardinality under scenario-product covering."""
    member_count = 17
    lines = [
        HEADER,
        "AWSTemplateFormatVersion: '2010-09-09'",
        "Description: 'Fixture: whole-Properties item cardinality with independent members.'",
        "Parameters:",
        "  OuterToggle:",
        "    Type: String",
        "    AllowedValues: ['true', 'false']",
    ]
    for index in range(member_count):
        lines.extend(
            [
                f"  Toggle{index:02d}:",
                "    Type: String",
                "    AllowedValues: ['true', 'false']",
            ]
        )
    lines.extend(["Conditions:", "  OuterEnabled: !Equals [!Ref OuterToggle, 'true']"])
    for index in range(member_count):
        lines.append(f"  Enabled{index:02d}: !Equals [!Ref Toggle{index:02d}, 'true']")
    lines.extend(
        [
            "Resources:",
            "  Function:",
            "    Type: AWS::Lambda::Function",
            "    Properties:",
            "      Fn::If:",
            "        - OuterEnabled",
            "        - Code: {S3Bucket: example-bucket, S3Key: function.zip}",
            "          Handler: example.Handler",
            "          Role: arn:aws:iam::123456789012:role/example",
            "          Runtime: python3.12",
            "          Tags: [{Key: Name, Value: cardinality-stress-fixture}]",
            "          VpcConfig:",
            "            SecurityGroupIds: [sg-00000000000000000]",
            "            SubnetIds:",
        ]
    )
    for index in range(member_count):
        subnet_id = f"subnet-{index:017x}"
        if index < 9:
            lines.append(f"              - !If [Enabled{index:02d}, {subnet_id}, !Ref AWS::NoValue]")
        else:
            lines.append(f"              - !If [Enabled{index:02d}, !Ref AWS::NoValue, {subnet_id}]")
    lines.extend(
        [
            "        - Code: {S3Bucket: example-bucket, S3Key: function.zip}",
            "          Handler: example.Handler",
            "          Role: arn:aws:iam::123456789012:role/example",
            "          Runtime: python3.12",
            "          Tags: [{Key: Name, Value: cardinality-stress-fixture}]",
            "          VpcConfig:",
            "            SecurityGroupIds: [sg-00000000000000000]",
            "            SubnetIds: [subnet-00000000000000000]",
        ]
    )
    write("whole_properties_item_cardinality_stress.yaml", "\n".join(lines) + "\n")


def gen_cross_reference_fanout() -> None:
    """A dense resource-to-resource graph with CROSS_REFERENCE_EDGE_COUNT edges.

    Every topic policy references every topic. This produces many distinct Ref
    edges without cycles or invalid targets, exercising graph construction,
    serialization, authored-reference rules, and repeated engine evaluation at
    the 500-resource CloudFormation limit.
    """
    lines = [
        HEADER,
        "AWSTemplateFormatVersion: '2010-09-09'",
        "Description: 'Fixture: dense cross-resource reference fan-out. Generated; no sensitive data.'",
        "Resources:",
    ]
    for index in range(CROSS_REFERENCE_TOPIC_COUNT):
        lines.extend(
            [
                f"  Topic{index:04d}:",
                "    Type: AWS::SNS::Topic",
                "    Properties:",
                "      Tags:",
                "        - Key: Purpose",
                "          Value: cross-reference-security-fixture",
            ]
        )
    for policy_index in range(CROSS_REFERENCE_POLICY_COUNT):
        lines.extend(
            [
                f"  Policy{policy_index:04d}:",
                "    Type: AWS::SNS::TopicPolicy",
                "    Properties:",
                "      PolicyDocument:",
                "        Version: '2012-10-17'",
                "        Statement:",
                f"          - Sid: AllowEventsPublish{policy_index:04d}",
                "            Effect: Allow",
                "            Principal:",
                "              Service: events.amazonaws.com",
                "            Action: 'sns:Publish'",
                "            Resource: '*'",
                "      Topics:",
            ]
        )
        for topic_index in range(CROSS_REFERENCE_TOPIC_COUNT):
            lines.append(f"        - !Ref Topic{topic_index:04d}")
    write("cross_reference_fanout.yaml", "\n".join(lines) + "\n")


def gen_cross_resource_scale() -> None:
    """RESOURCE_COUNT resources of one type that all share the same primary
    identifier value.

    The primary-identifier uniqueness rule groups resources of a type by their
    resolved identifier value and compares the members of each group. Giving every
    resource the same ``AWS::ApiGateway::DomainName`` ``DomainName`` places all of
    them in a single group - the worst case (every pair compared) for that
    cross-resource rule - and exercises the bound the 500-resource template limit
    places on pairwise comparison.
    """
    shared_domain_name = "duplicate.example.com"
    lines = [
        HEADER,
        "AWSTemplateFormatVersion: '2010-09-09'",
        "Description: 'Fixture: many resources sharing one primary identifier. Generated; no sensitive data.'",
        "Resources:",
    ]
    for i in range(RESOURCE_COUNT):
        lines.append(f"  Domain{i:04d}:")
        lines.append("    Type: AWS::ApiGateway::DomainName")
        lines.append("    Properties:")
        lines.append(f"      DomainName: '{shared_domain_name}'")
    write("cross_resource_scale.yaml", "\n".join(lines) + "\n")


def gen_pathological_conditions() -> None:
    """Conditions with large dependency closures over many shared parameters.

    PATHOLOGICAL_BASE_VARS base conditions each test a distinct parameter, and
    every one of the PATHOLOGICAL_DERIVED derived conditions references ALL of
    those base conditions through helper/group conditions. A satisfiability query
    over any derived condition therefore has a dependency closure spanning every
    base parameter, which is the worst case for the consistency check's parameter
    enumeration.

    To keep every Fn::And/Fn::Or within CloudFormation's 2..10 arity limit, the
    24 base conditions are split into groups of at most 10 via helper conditions.
    The derived conditions then combine these helper groups (2-3 operands each),
    preserving the full dependency closure.

    A resource is gated on the last derived condition so the validate path also
    runs satisfiability during scenario resolution. Totals stay under the
    200-condition and 10 MiB limits.
    """
    lines = [
        HEADER,
        "AWSTemplateFormatVersion: '2010-09-09'",
        "Description: 'Fixture: conditions with large dependency closures. Generated; no sensitive data.'",
        "Parameters:",
    ]
    for i in range(PATHOLOGICAL_BASE_VARS):
        lines.append(f"  Param{i:02d}:")
        lines.append("    Type: String")
        lines.append("    AllowedValues: ['yes', 'no']")
        lines.append("    Default: 'no'")

    lines.append("Conditions:")
    base_conditions = [f"Base{i:02d}" for i in range(PATHOLOGICAL_BASE_VARS)]
    for i, name in enumerate(base_conditions):
        lines.append(f"  {name}: !Equals [!Ref Param{i:02d}, 'yes']")

    # Build helper/group conditions that split the 24 base conditions into chunks
    # of at most 10 (CloudFormation's arity limit for Fn::And/Fn::Or). Each
    # helper is an Fn::And over a chunk, then derived conditions combine helpers.
    # This preserves the dependency closure spanning all 24 parameters while
    # keeping every operator invocation within the arity limit.
    group_size = 8  # Use groups of 8 for comfortable margin under the 10 limit
    groups_and = []  # Helper condition names for Fn::And groups
    groups_or = []   # Helper condition names for Fn::Or groups

    for chunk_idx in range(0, PATHOLOGICAL_BASE_VARS, group_size):
        chunk = base_conditions[chunk_idx:chunk_idx + group_size]
        operands = ", ".join(f"!Condition {c}" for c in chunk)
        and_name = f"GroupAnd{chunk_idx:02d}"
        or_name = f"GroupOr{chunk_idx:02d}"
        lines.append(f"  {and_name}: !And [{operands}]")
        lines.append(f"  {or_name}: !Or [{operands}]")
        groups_and.append(and_name)
        groups_or.append(or_name)

    # Count helper conditions used so far
    helper_count = len(groups_and) + len(groups_or)  # 6 helpers (3 And + 3 Or)

    # Derived conditions combine the helper groups. Each derived condition
    # references ALL helper groups (3 groups, within 2..10 limit), so its full
    # dependency closure still spans all 24 base parameters.
    and_operands = ", ".join(f"!Condition {g}" for g in groups_and)
    or_operands = ", ".join(f"!Condition {g}" for g in groups_or)

    # Ensure we stay under 200 total conditions
    # Total = 24 base + helper_count + PATHOLOGICAL_DERIVED
    max_derived = 200 - PATHOLOGICAL_BASE_VARS - helper_count
    derived_count = min(PATHOLOGICAL_DERIVED, max_derived)

    for offset in range(derived_count):
        if offset % 2 == 0:
            lines.append(f"  Derived{offset:03d}: !And [{and_operands}]")
        else:
            lines.append(f"  Derived{offset:03d}: !Or [{or_operands}]")

    gated_condition = f"Derived{derived_count - 1:03d}"
    lines.append("Resources:")
    lines.append("  GatedTopic:")
    lines.append("    Type: AWS::SNS::Topic")
    lines.append(f"    Condition: {gated_condition}")
    lines.append("    Properties:")
    lines.append(f"      DisplayName: !If [{gated_condition}, 'enabled', 'disabled']")
    write("pathological_conditions.yaml", "\n".join(lines) + "\n")


def gen_condition_fusion() -> None:
    """Conditions layered over a few shared pseudo-parameters.

    This is the shape of real deployment templates that made CDK's default
    template validation stall for hours: FUSION_LAYERED derived conditions, each
    an And/Or over conditions that all compare the same three inputs (partition,
    region, stage), so every condition is reachable from every other through the
    inputs they share. Deciding compatibility by searching condition truth
    assignments is exponential in the number of conditions, whereas the inputs
    themselves have only a few values each. Resources gated on the layered
    conditions make the validate path run satisfiability during scenario
    resolution as well. Totals stay under the 200-condition and 10 MiB limits.
    """
    lines = [
        HEADER,
        "AWSTemplateFormatVersion: '2010-09-09'",
        "Description: 'Fixture: conditions layered over shared inputs. Generated; no sensitive data.'",
        "Parameters:",
        "  Stage:",
        "    Type: String",
        "    AllowedValues: ['prod', 'gamma', 'beta', 'dev']",
        "    Default: 'dev'",
        "Conditions:",
    ]
    base_conditions = []
    for i, partition in enumerate(FUSION_PARTITIONS):
        lines.append(f"  IsPartition{i:02d}: !Equals [!Ref 'AWS::Partition', '{partition}']")
        base_conditions.append(f"IsPartition{i:02d}")
    for i, region in enumerate(FUSION_REGIONS):
        lines.append(f"  IsRegion{i:02d}: !Equals [!Ref 'AWS::Region', '{region}']")
        base_conditions.append(f"IsRegion{i:02d}")
    for i, stage in enumerate(FUSION_STAGES):
        lines.append(f"  IsStage{i:02d}: !Equals [!Ref Stage, '{stage}']")
        base_conditions.append(f"IsStage{i:02d}")

    names = list(base_conditions)
    for offset in range(FUSION_LAYERED):
        op = "!And" if offset % 2 == 0 else "!Or"
        operands = [names[(offset * 7 + step * 3) % len(names)] for step in range(3)]
        lines.append(f"  Layered{offset:03d}: {op} [{', '.join('!Condition ' + o for o in operands)}]")
        names.append(f"Layered{offset:03d}")

    lines.append("Resources:")
    for offset in range(FUSION_GATED_RESOURCES):
        gated_condition = names[len(names) - 1 - offset]
        lines.append(f"  GatedTopic{offset:02d}:")
        lines.append("    Type: AWS::SNS::Topic")
        lines.append(f"    Condition: {gated_condition}")
        lines.append("    Properties:")
        lines.append(f"      DisplayName: !If [{gated_condition}, 'enabled', 'disabled']")
    write("condition_fusion.yaml", "\n".join(lines) + "\n")


def gen_condition_chain(
    filename: str,
    parameter_count: int,
    condition_count: int,
    resource_count: int,
    description: str,
) -> None:
    """The recursive parameter-and-condition shape published in the CDK repro."""
    lines = [
        HEADER,
        "AWSTemplateFormatVersion: '2010-09-09'",
        f"Description: '{description}'",
        "Parameters:",
    ]
    for index in range(parameter_count):
        lines.append(f"  Param{index:02d}:")
        lines.append("    Type: String")
        lines.append("    AllowedValues: ['yes', 'no']")
        lines.append("    Default: 'no'")

    lines.extend(
        [
            "Conditions:",
            "  Cond00: !Equals [!Ref Param00, 'yes']",
        ]
    )
    for index in range(1, condition_count):
        previous = index - 1
        previous_alternative = max(0, index - 2)
        parameter = index % parameter_count
        lines.append(f"  Cond{index:02d}:")
        lines.append("    Fn::And:")
        lines.append(f"      - Condition: Cond{previous:02d}")
        lines.append("      - Fn::Or:")
        lines.append(f"          - Fn::Equals: [!Ref Param{parameter:02d}, 'yes']")
        lines.append("          - Fn::Not:")
        lines.append(f"              - Condition: Cond{previous_alternative:02d}")

    def nested_if(depth: int, index: int) -> str:
        if depth == 0:
            return f"!Ref Param{index % parameter_count:02d}"
        condition = (index + depth) % condition_count
        when_true = nested_if(depth - 1, index + 1)
        when_false = nested_if(depth - 1, index + 2)
        return f"!If [Cond{condition:02d}, {when_true}, {when_false}]"

    lines.append("Resources:")
    for index in range(resource_count):
        gated_condition = (condition_count - 1 - index) % condition_count
        lines.append(f"  GatedTopic{index:02d}:")
        lines.append("    Type: AWS::SNS::Topic")
        lines.append(f"    Condition: Cond{gated_condition:02d}")
        lines.append("    Properties:")
        lines.append(f"      TopicName: !Join ['-', [{nested_if(2, index)}, 'x']]")
        lines.append(f"      DisplayName: {nested_if(2, index + 1)}")
    write(filename, "\n".join(lines) + "\n")


def gen_condition_chain_boundary() -> None:
    """The expensive 20-parameter boundary from the public reproduction."""
    gen_condition_chain(
        "condition_chain_boundary.yaml",
        CHAIN_BOUNDARY_PARAMS,
        CHAIN_BOUNDARY_CONDITIONS,
        CHAIN_BOUNDARY_RESOURCES,
        "Fixture: recursive condition chain at the parameter-space boundary. Generated; no sensitive data.",
    )


def gen_condition_chain_wide() -> None:
    """The reported 73-parameter declaration with the same condition graph."""
    gen_condition_chain(
        "condition_chain_wide.yaml",
        CHAIN_WIDE_PARAMS,
        CHAIN_WIDE_CONDITIONS,
        CHAIN_WIDE_RESOURCES,
        "Fixture: recursive condition chain with 73 parameters. Generated; no sensitive data.",
    )


def gen_combined_conditions() -> None:
    """A valid maximum-size condition set combining every expensive shape."""
    lines = [
        HEADER,
        "AWSTemplateFormatVersion: '2010-09-09'",
        "Description: 'Fixture: combined worst-case condition analysis. Generated; no sensitive data.'",
        "Parameters:",
    ]
    for index in range(COMBINED_PARAMETER_COUNT):
        lines.append(f"  Param{index:02d}:")
        if index == 70:
            lines.append("    Type: CommaDelimitedList")
        else:
            lines.append("    Type: String")
            lines.append("    AllowedValues: ['yes', 'no']")
            lines.append("    Default: 'no'")
    lines.extend(
        [
            "  Stage:",
            "    Type: String",
            "    AllowedValues: ['prod', 'gamma', 'beta', 'dev']",
            "    Default: 'dev'",
            "Conditions:",
            "  Chain00: !Equals [!Ref Param00, 'yes']",
        ]
    )

    chain_names = ["Chain00"]
    for index in range(1, COMBINED_CHAIN_CONDITIONS):
        previous = index - 1
        previous_alternative = max(0, index - 2)
        lines.append(f"  Chain{index:02d}:")
        lines.append("    Fn::And:")
        lines.append(f"      - Condition: Chain{previous:02d}")
        lines.append("      - Fn::Or:")
        lines.append(f"          - Fn::Equals: [!Ref Param{index % 20:02d}, 'yes']")
        lines.append("          - Fn::Not:")
        lines.append(f"              - Condition: Chain{previous_alternative:02d}")
        chain_names.append(f"Chain{index:02d}")

    shared_names = []
    for index, partition in enumerate(FUSION_PARTITIONS):
        name = f"SharedPartition{index:02d}"
        lines.append(f"  {name}: !Equals [!Ref 'AWS::Partition', '{partition}']")
        shared_names.append(name)
    for index, region in enumerate(FUSION_REGIONS):
        name = f"SharedRegion{index:02d}"
        lines.append(f"  {name}: !Equals [!Ref 'AWS::Region', '{region}']")
        shared_names.append(name)
    for index, stage in enumerate(FUSION_STAGES):
        name = f"SharedStage{index:02d}"
        lines.append(f"  {name}: !Equals [!Ref Stage, '{stage}']")
        shared_names.append(name)

    fusion_inputs = shared_names + chain_names
    fusion_names = []
    for index in range(COMBINED_FUSION_CONDITIONS):
        operator = "!And" if index % 2 == 0 else "!Or"
        operands = [fusion_inputs[(index * 7 + step * 11) % len(fusion_inputs)] for step in range(3)]
        name = f"Fusion{index:03d}"
        lines.append(f"  {name}: {operator} [{', '.join('!Condition ' + operand for operand in operands)}]")
        fusion_inputs.append(name)
        fusion_names.append(name)

    wide_base_names = []
    for index in range(COMBINED_WIDE_PARAMETERS):
        name = f"WideBase{index:02d}"
        lines.append(f"  {name}: !Equals [!Ref Param{40 + index:02d}, 'yes']")
        wide_base_names.append(name)

    wide_and_groups = []
    wide_or_groups = []
    for start in range(0, COMBINED_WIDE_PARAMETERS, 8):
        chunk = wide_base_names[start:start + 8]
        operands = ", ".join(f"!Condition {name}" for name in chunk)
        and_name = f"WideGroupAnd{start:02d}"
        or_name = f"WideGroupOr{start:02d}"
        lines.append(f"  {and_name}: !And [{operands}]")
        lines.append(f"  {or_name}: !Or [{operands}]")
        wide_and_groups.append(and_name)
        wide_or_groups.append(or_name)

    wide_names = []
    for index in range(COMBINED_WIDE_CONDITIONS):
        groups = wide_and_groups if index % 2 == 0 else wide_or_groups
        operator = "!And" if index % 2 == 0 else "!Or"
        operands = groups + [fusion_names[(index * 3) % len(fusion_names)]]
        name = f"Wide{index:02d}"
        lines.append(f"  {name}: {operator} [{', '.join('!Condition ' + operand for operand in operands)}]")
        wide_names.append(name)

    lines.extend(
        [
            "  OpaqueValue:",
            "    Fn::Equals:",
            "      - Fn::Select: [0, !Ref Param70]",
            "      - reserved",
        ]
    )

    demorgan_names = []
    previous = "OpaqueValue"
    demorgan_sources = wide_names + fusion_names[-10:] + chain_names[-10:]
    for index in range(COMBINED_DEMORGAN_CONDITIONS):
        source = demorgan_sources[(index * 5) % len(demorgan_sources)]
        inner_operator = "Fn::Or" if index % 2 == 0 else "Fn::And"
        name = f"DeMorgan{index:02d}"
        lines.append(f"  {name}:")
        lines.append("    Fn::Not:")
        lines.append(f"      - {inner_operator}:")
        lines.append("          - Fn::Not:")
        lines.append(f"              - Condition: {previous}")
        lines.append("          - Fn::Not:")
        lines.append(f"              - Condition: {source}")
        demorgan_names.append(name)
        previous = name

    condition_count = (
        COMBINED_CHAIN_CONDITIONS
        + len(shared_names)
        + COMBINED_FUSION_CONDITIONS
        + len(wide_base_names)
        + len(wide_and_groups)
        + len(wide_or_groups)
        + len(wide_names)
        + 1
        + len(demorgan_names)
    )
    if condition_count != 200:
        raise RuntimeError(f"combined fixture must contain exactly 200 conditions, found {condition_count}")

    lines.extend(
        [
            "Rules:",
            "  CombinedConstraint:",
            "    RuleCondition: !Equals [!Ref Param64, 'yes']",
            "    Assertions:",
            "      - Assert: !Or [!Equals [!Ref Param65, 'yes'], !Equals [!Ref Param66, 'no']]",
            "Resources:",
        ]
    )
    for index in range(COMBINED_RESOURCES):
        gated_condition = demorgan_names[len(demorgan_names) - 1 - index]
        inner_condition = fusion_names[(index * 7) % len(fusion_names)]
        lines.append(f"  CombinedTopic{index:02d}:")
        lines.append("    Type: AWS::SNS::Topic")
        lines.append(f"    Condition: {gated_condition}")
        lines.append("    Properties:")
        lines.append(
            f"      DisplayName: !If [{gated_condition}, !If [{inner_condition}, 'enabled', 'degraded'], 'disabled']"
        )
        lines.append(f"      TopicName: !Join ['-', [!Ref Param{index % 20:02d}, '{index:02d}']]")
    write("combined_conditions.yaml", "\n".join(lines) + "\n")


# ForEach branch-explosion fixture. Three levels of nested Fn::ForEach loops each
# iterating over a collection of values. The loop body is intentionally wide
# (many properties per resource) so that the combinatorial expansion exhausts the
# 100k work budget after a few hundred generated resources, allowing both engines
# and all binding suites to finish within 60 seconds.
FOREACH_EXPLOSION_OUTER = 8
FOREACH_EXPLOSION_MIDDLE = 8
FOREACH_EXPLOSION_INNER = 8
# Number of metadata entries copied into each generated resource. Metadata is
# intentionally schema-opaque: it creates deterministic transform work without
# producing one schema diagnostic per synthetic field. At 256 entries, the full
# 8³ expansion exceeds the 100k work budget before 500 resources materialize.
FOREACH_BODY_PROPERTIES = 256


def gen_foreach_branch_explosion() -> None:
    """Nested Fn::ForEach loops that exceed the expansion-work budget."""
    outer_items = ", ".join(f"O{i}" for i in range(FOREACH_EXPLOSION_OUTER))
    middle_items = ", ".join(f"M{i}" for i in range(FOREACH_EXPLOSION_MIDDLE))
    inner_items = ", ".join(f"I{i}" for i in range(FOREACH_EXPLOSION_INNER))
    # Build a wide metadata body so each iteration consumes deterministic
    # expansion work without asking the resource schema to validate fake fields.
    prop_lines = ""
    for p in range(FOREACH_BODY_PROPERTIES):
        prop_lines += f"                    Prop{p}: !Sub \"value-${{A}}-${{B}}-${{C}}-{p}\"\n"
    content = f"""{HEADER}AWSTemplateFormatVersion: "2010-09-09"
Description: >-
  Fixture: nested Fn::ForEach branch explosion. Generated; no sensitive data.
Transform: AWS::LanguageExtensions
Resources:
  Fn::ForEach::Outer:
    - A
    - [{outer_items}]
    - Fn::ForEach::Middle:
        - B
        - [{middle_items}]
        - Fn::ForEach::Inner:
            - C
            - [{inner_items}]
            - R&{{A}}&{{B}}&{{C}}:
                Type: AWS::SNS::Topic
                Properties:
                  TopicName: !Sub "topic-${{A}}-${{B}}-${{C}}"
                Metadata:
                  ExpansionPayload:
{prop_lines}"""
    write("foreach_branch_explosion.yaml", content)


# Deep YAML nesting fixture. A YAML template with mapping-heavy nesting
# at a depth that would overflow a recursive traversal. Confirms the YAML
# loader enforces the structural nesting bound and rejects the document with
# a located parse error rather than building a deep tree that could exhaust
# the stack during traversal/drop.
YAML_NESTING_DEPTH = 600


def gen_deep_yaml_nesting() -> None:
    """A YAML template with very deep mapping nesting."""
    lines = [
        HEADER.rstrip(),
        'AWSTemplateFormatVersion: "2010-09-09"',
        "Description: >-",
        "  Fixture: deeply nested YAML mappings. Generated; no sensitive data.",
        "Resources:",
        "  DeepResource:",
        "    Type: AWS::SNS::Topic",
        "    Properties:",
        "      DeliveryPolicy:",
    ]
    indent = 8
    for i in range(YAML_NESTING_DEPTH):
        lines.append(f"{' ' * indent}Level{i}:")
        indent += 2
    lines.append(f"{' ' * indent}leaf: value")
    write("deep_yaml_nesting.yaml", "\n".join(lines) + "\n")


# Deep valid-intrinsic resolution fixture. A template with deeply nested Fn::If
# intrinsics that the resolver must walk. It uses long-form mappings so this
# fixture isolates intrinsic construction and resolution; the separate deep-YAML
# fixture covers parser depth. The depth remains substantial but below both the
# resolver and YAML nesting limits.
DEEP_INTRINSIC_DEPTH = 64


def gen_deep_intrinsic_resolution() -> None:
    """A valid template with deeply nested long-form Fn::If mappings."""
    lines = [
        HEADER.rstrip(),
        'AWSTemplateFormatVersion: "2010-09-09"',
        "Description: >-",
        "  Fixture: deeply nested Fn::If chains. Generated; no sensitive data.",
        "Conditions:",
        "  IsUsEast1: !Equals [!Ref 'AWS::Region', 'us-east-1']",
        "Resources:",
        "  DeepIfResource:",
        "    Type: AWS::SNS::Topic",
        "    Properties:",
        "      TopicName:",
        "        Fn::If:",
    ]

    # Each true branch contains another long-form Fn::If. Reusing one condition
    # verifies that scenario resolution follows an established assignment rather
    # than materializing an exponential set of impossible worlds.
    def append_if_arguments(depth: int, indent: int) -> None:
        prefix = " " * indent
        lines.append(f"{prefix}- IsUsEast1")
        if depth + 1 == DEEP_INTRINSIC_DEPTH:
            lines.append(f'{prefix}- "deep-leaf-value"')
        else:
            lines.append(f"{prefix}- Fn::If:")
            append_if_arguments(depth + 1, indent + 4)
        lines.append(f"{prefix}- fallback-{depth}")

    append_if_arguments(0, 10)

    write("deep_intrinsic_resolution.yaml", "\n".join(lines) + "\n")

# Independent conditions on the members of one value. CloudFormation allows 200
# parameters and does not cap conditions, so a resource exposing this many
# optional members through parameters is a valid template; validation must stay
# polynomial in the member count rather than enumerate the 2^N joint assignments.
INDEPENDENT_LIST_ITEMS = 18
INDEPENDENT_PROPERTIES = 16
INDEPENDENT_OBJECT_KEYS = 16
INDEPENDENT_STATEMENTS = 16

# Lambda function properties that are optional in the resource schema, each with
# a value accepted by that property.
OPTIONAL_LAMBDA_PROPERTIES = [
    ("Description", "!Ref Toggle00"),
    ("MemorySize", "256"),
    ("Timeout", "30"),
    ("ReservedConcurrentExecutions", "5"),
    ("KmsKeyArn", "!Sub 'arn:${AWS::Partition}:kms:${AWS::Region}:${AWS::AccountId}:key/fixture'"),
    ("Environment", "{Variables: {STAGE: !Ref Toggle00}}"),
    ("TracingConfig", "{Mode: Active}"),
    ("DeadLetterConfig", "{TargetArn: !Sub 'arn:${AWS::Partition}:sqs:${AWS::Region}:${AWS::AccountId}:fixture'}"),
    ("VpcConfig", "{SubnetIds: [subnet-00000000], SecurityGroupIds: [sg-00000000]}"),
    ("Layers", "[!Sub 'arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:layer:fixture:1']"),
    ("Architectures", "[arm64]"),
    ("EphemeralStorage", "{Size: 1024}"),
    ("FunctionName", "!Ref Toggle00"),
    ("LoggingConfig", "{LogFormat: JSON}"),
    ("SnapStart", "{ApplyOn: PublishedVersions}"),
    ("Tags", "[{Key: team, Value: !Ref Toggle00}]"),
]

# Alias fan-out of the YAML alias fixture: LEVELS nested anchors, each a sequence
# of WIDTH aliases to the previous level, so a copying alias resolver builds
# WIDTH^LEVELS scalars from a few hundred bytes.
YAML_ALIAS_WIDTH = 9
YAML_ALIAS_LEVELS = 8
YAML_ALIAS_DEPTH_PER_LEVEL = 64
YAML_ALIAS_DEPTH_LEVELS = 9
SCENARIO_COVERAGE_SIBLINGS = 13
SCENARIO_CORRECTNESS_CONDITIONS = 8 + SCENARIO_COVERAGE_SIBLINGS


def independent_condition_header(description: str, count: int) -> list[str]:
    lines = [
        HEADER,
        "AWSTemplateFormatVersion: '2010-09-09'",
        f"Description: 'Fixture: {description}. Generated; no sensitive data.'",
        "Parameters:",
    ]
    for index in range(count):
        lines += [f"  Toggle{index:02d}:", "    Type: String", "    Default: ''"]
    lines.append("Conditions:")
    for index in range(count):
        lines.append(f"  Enabled{index:02d}: !Not [!Equals [!Ref Toggle{index:02d}, '']]")
    return lines


def lambda_function_lines(resource_name: str) -> list[str]:
    return [
        f"  {resource_name}Role:",
        "    Type: AWS::IAM::Role",
        "    Properties:",
        "      AssumeRolePolicyDocument:",
        "        Version: '2012-10-17'",
        "        Statement:",
        "          - Effect: Allow",
        "            Principal: {Service: lambda.amazonaws.com}",
        "            Action: 'sts:AssumeRole'",
        f"  {resource_name}:",
        "    Type: AWS::Lambda::Function",
        "    Properties:",
        "      Runtime: python3.12",
        "      Handler: index.handler",
        f"      Role: !GetAtt {resource_name}Role.Arn",
        "      Code: {ZipFile: 'def handler(event, context): return None'}",
    ]


def gen_independent_conditions_list_items() -> None:
    """One schema-constrained list whose items are independently gated."""
    lines = independent_condition_header("independent conditions on list items", INDEPENDENT_LIST_ITEMS)
    lines += [
        "Resources:",
        "  Analyzer:",
        "    Type: AWS::AccessAnalyzer::Analyzer",
        "    Properties:",
        "      Type: ACCOUNT",
        "      Tags:",
    ]
    for index in range(INDEPENDENT_LIST_ITEMS):
        lines.append(
            f"        - !If [Enabled{index:02d}, {{Key: tag-{index:02d}, Value: !Ref Toggle{index:02d}}}, "
            "!Ref AWS::NoValue]"
        )
    write("independent_conditions_list_items.yaml", "\n".join(lines) + "\n")


def gen_independent_conditions_properties() -> None:
    """One resource whose optional top-level properties are each independently gated.

    Rules that read the whole Properties block must expand only the properties they
    inspect; otherwise 2^16 joint scenarios are materialized per rule.
    """
    if len(OPTIONAL_LAMBDA_PROPERTIES) != INDEPENDENT_PROPERTIES:
        raise RuntimeError("the optional Lambda property list must match INDEPENDENT_PROPERTIES")
    lines = independent_condition_header("independent conditions on optional properties", INDEPENDENT_PROPERTIES)
    lines += ["Resources:"] + lambda_function_lines("Function")
    for index, (name, value) in enumerate(OPTIONAL_LAMBDA_PROPERTIES):
        lines.append(f"      {name}: !If [Enabled{index:02d}, {value}, !Ref AWS::NoValue]")
    write("independent_conditions_properties.yaml", "\n".join(lines) + "\n")


def gen_independent_conditions_object_keys() -> None:
    """One nested object whose keys are each independently gated."""
    lines = independent_condition_header("independent conditions on object keys", INDEPENDENT_OBJECT_KEYS)
    lines += ["Resources:"] + lambda_function_lines("Function") + ["      Environment:", "        Variables:"]
    for index in range(INDEPENDENT_OBJECT_KEYS):
        lines.append(
            f"          VARIABLE_{index:02d}: !If [Enabled{index:02d}, !Ref Toggle{index:02d}, !Ref AWS::NoValue]"
        )
    write("independent_conditions_object_keys.yaml", "\n".join(lines) + "\n")


def gen_independent_conditions_statements() -> None:
    """One IAM policy document whose statements are each independently gated.

    Policy analysis evaluates the document as a whole, so it exercises the joint
    scenario product directly; the covering strategy must keep it linear.
    """
    lines = independent_condition_header("independent conditions on policy statements", INDEPENDENT_STATEMENTS)
    lines += [
        "Resources:",
        "  Role:",
        "    Type: AWS::IAM::Role",
        "    Properties:",
        "      AssumeRolePolicyDocument:",
        "        Version: '2012-10-17'",
        "        Statement:",
        "          - Effect: Allow",
        "            Principal: {Service: lambda.amazonaws.com}",
        "            Action: 'sts:AssumeRole'",
        "      Policies:",
        "        - PolicyName: inline",
        "          PolicyDocument:",
        "            Version: '2012-10-17'",
        "            Statement:",
    ]
    for index in range(INDEPENDENT_STATEMENTS):
        lines.append(
            f"              - !If [Enabled{index:02d}, {{Effect: Allow, Action: 's3:GetObject', "
            f"Resource: !Sub 'arn:${{AWS::Partition}}:s3:::fixture-{index:02d}/*'}}, !Ref AWS::NoValue]"
        )
    write("independent_conditions_statements.yaml", "\n".join(lines) + "\n")


def gen_conditional_scenario_correctness() -> None:
    """Condition-sensitive checks that must remain exact beyond the product bound."""
    lines = independent_condition_header("conditional scenario correctness", SCENARIO_CORRECTNESS_CONDITIONS)
    lines += [
        "Resources:",
        "  SharedRole:",
        "    Type: AWS::IAM::Role",
        "    Properties:",
        "      AssumeRolePolicyDocument:",
        "        Version: '2012-10-17'",
        "        Statement:",
        "          - Effect: Allow",
        "            Principal: {Service: lambda.amazonaws.com}",
        "            Action: 'sts:AssumeRole'",
    ]

    def append_function(name: str, runtime: str = "python3.12") -> None:
        lines.extend(
            [
                f"  {name}:",
                "    Type: AWS::Lambda::Function",
                "    Properties:",
                f"      Runtime: {runtime}",
                "      Handler: index.handler",
                "      Role: !GetAtt SharedRole.Arn",
                "      Code: {S3Bucket: fixture, S3Key: function.zip}",
            ]
        )

    append_function("ComplementaryArchitectureFunction")
    lines += [
        "      Architectures:",
        "        - !If [Enabled00, !ImportValue ArchitectureA, !Ref AWS::NoValue]",
        "        - !If [Enabled00, !Ref AWS::NoValue, !ImportValue ArchitectureB]",
    ]
    append_function("RepeatedConditionFunction")
    lines += [
        "      Architectures:",
        "        - x86_64",
        "        - !If [Enabled01, !If [Enabled01, !Ref AWS::NoValue, arm64], !Ref AWS::NoValue]",
    ]
    append_function("NestedUniqueFunction")
    lines += [
        "      Tags:",
        "        - Key: Stage",
        "          Value: !If [Enabled02, prod, dev]",
        "        - {Key: Stage, Value: dev}",
    ]
    append_function("SnapStartFunction", "java21")
    lines.append("      SnapStart: !If [Enabled03, !Ref AWS::NoValue, {ApplyOn: PublishedVersions}]")
    lines += [
        "  TaggedTopic:",
        "    Type: AWS::SNS::Topic",
        "    Properties: !If",
        "      - Enabled04",
        "      - TopicName: tagged-a",
        "        Tags: !If",
        "          - Enabled04",
        "          - [{Key: team, Value: a}]",
        "          - !Ref AWS::NoValue",
        "      - TopicName: tagged-b",
        "        Tags: [{Key: team, Value: b}]",
        "  Record:",
        "    Type: AWS::Route53::RecordSet",
        "    Properties:",
        "      HostedZoneName: example.com.",
        "      Name: www.example.com.",
        "      Type: A",
        "      TTL: '300'",
        "      ResourceRecords:",
        "        - !If [Enabled05, 192.0.2.1, !If [Enabled06, 192.0.2.2, !If [Enabled07, not-an-address, 192.0.2.3]]]",
    ]
    for index in range(SCENARIO_COVERAGE_SIBLINGS):
        condition_index = index + 8
        lines.append(
            f"        - !If [Enabled{condition_index:02d}, 198.51.100.{index + 1}, !Ref AWS::NoValue]"
        )
    write("conditional_scenario_correctness.yaml", "\n".join(lines) + "\n")


def gen_yaml_alias_expanded_depth() -> None:
    """An alias chain whose expanded nesting, but not node count, exceeds the depth limit."""
    open_containers = "[" * YAML_ALIAS_DEPTH_PER_LEVEL
    close_containers = "]" * YAML_ALIAS_DEPTH_PER_LEVEL
    lines = [
        HEADER,
        "AWSTemplateFormatVersion: '2010-09-09'",
        "Metadata:",
        f"  Level0: &level0 {open_containers}x{close_containers}",
    ]
    for level in range(1, YAML_ALIAS_DEPTH_LEVELS):
        lines.append(
            f"  Level{level}: &level{level} {open_containers}*level{level - 1}{close_containers}"
        )
    lines += ["Resources:", "  Topic:", "    Type: AWS::SNS::Topic"]
    write("yaml_alias_expanded_depth.yaml", "\n".join(lines) + "\n")


def gen_yaml_alias_expansion() -> None:
    """Nested YAML aliases whose copied expansion is exponential in the nesting depth."""
    lines = [
        HEADER,
        "AWSTemplateFormatVersion: '2010-09-09'",
        f"Description: 'Fixture: {YAML_ALIAS_LEVELS} levels of {YAML_ALIAS_WIDTH} YAML aliases. "
        "Generated; no sensitive data.'",
        "Metadata:",
        f"  Level0: &level0 [{', '.join(['x'] * YAML_ALIAS_WIDTH)}]",
    ]
    for level in range(1, YAML_ALIAS_LEVELS):
        aliases = ", ".join([f"*level{level - 1}"] * YAML_ALIAS_WIDTH)
        lines.append(f"  Level{level}: &level{level} [{aliases}]")
    lines += [
        "Resources:",
        "  Topic:",
        "    Type: AWS::SNS::Topic",
        "    Metadata:",
        f"      Expanded: *level{YAML_ALIAS_LEVELS - 1}",
    ]
    write("yaml_alias_expansion.yaml", "\n".join(lines) + "\n")


def gen_yaml_shared_sequence_aliases() -> None:
    """Exercise successful reuse of both a sequence and its anchored children."""
    waves = [
        ("us-east-1", "us-east-2", "us-west-1"),
        ("us-west-2", "ca-central-1", "ca-west-1"),
        ("eu-west-1", "eu-west-2", "eu-west-3"),
        ("eu-central-1", "eu-central-2", "eu-north-1"),
        ("eu-south-1", "eu-south-2", "il-central-1"),
        ("ap-south-1", "ap-south-2", "ap-east-1"),
        ("ap-southeast-1", "ap-southeast-2", "ap-southeast-3"),
        ("ap-northeast-1", "ap-northeast-2", "ap-northeast-3"),
    ]
    lines = [
        "# Generated by resources/security/generate.py - do not edit by hand.",
        "AWSTemplateFormatVersion: '2010-09-09'",
        "Description: Shared rollout plans for regional subnet groups",
        "Metadata:",
        "  RegionalWaves:",
    ]
    for index, regions in enumerate(waves):
        lines.append(f"    - &wave{index}")
        for region in regions:
            lines.append(f"      - &{region}")
            for zone in ("a", "b", "c"):
                subnets = ", ".join(f"{region}-{zone}-{role}" for role in ("edge", "services", "data"))
                lines.append(f"        - [{subnets}]")

    lines.append("  MaintenanceRollout:")
    lines.extend(f"    - *wave{index}" for index in range(len(waves)))
    lines.append("  CanaryRollout:")
    lines.extend(f"    - *{regions[0]}" for regions in waves)
    lines.extend([
        "Resources:",
        "  EventsQueue:",
        "    Type: AWS::SQS::Queue",
        "    Properties:",
        "      SqsManagedSseEnabled: true",
    ])
    write("yaml_shared_sequence_aliases.yaml", "\n".join(lines) + "\n")


def gen_many_property_leaves() -> None:
    """Two resources with MANY_LEAF_ITEM_COUNT schema-constrained object leaves each."""
    lines = [
        HEADER,
        "AWSTemplateFormatVersion: '2010-09-09'",
        f"Description: 'Fixture: {MANY_LEAF_ITEM_COUNT} object leaves per list property. "
        "Generated; no sensitive data.'",
        "Resources:",
        "  WideTable:",
        "    Type: AWS::Glue::Table",
        "    Properties:",
        "      CatalogId: !Ref AWS::AccountId",
        "      DatabaseName: performance_database",
        "      TableInput:",
        "        Name: many_property_leaves",
        "        TableType: EXTERNAL_TABLE",
        "        PartitionKeys:",
    ]
    for i in range(MANY_LEAF_PARTITION_KEY_COUNT):
        lines.append(f"          - Name: partition_{i:04d}")
        lines.append("            Type: string")
    lines += [
        "        StorageDescriptor:",
        "          Columns:",
    ]
    for i in range(MANY_LEAF_ITEM_COUNT):
        lines.append(f"            - Name: column_{i:04d}")
        lines.append(f"              Type: {MANY_LEAF_COLUMN_TYPES[i % len(MANY_LEAF_COLUMN_TYPES)]}")
    lines += [
        "  WideProvisionedProduct:",
        "    Type: AWS::ServiceCatalog::CloudFormationProvisionedProduct",
        "    Properties:",
        "      ProductName: performance-product",
        "      ProvisioningArtifactName: v1",
        "      Tags:",
        "        - Key: fixture",
        "          Value: many-property-leaves",
        "      ProvisioningParameters:",
    ]
    for i in range(MANY_LEAF_ITEM_COUNT):
        lines.append(f"        - Key: parameter_{i:04d}")
        lines.append(f"          Value: value_{i:04d}")
    write("many_property_leaves.yaml", "\n".join(lines) + "\n")


def main() -> None:
    gen_deep_nesting()
    gen_many_conditions()
    gen_scenario_assignment_budget()
    gen_whole_properties_item_cardinality_stress()
    gen_many_resources()
    gen_cross_reference_fanout()
    gen_cross_resource_scale()
    gen_pathological_conditions()
    gen_condition_fusion()
    gen_condition_chain_boundary()
    gen_condition_chain_wide()
    gen_combined_conditions()
    gen_foreach_branch_explosion()
    gen_deep_yaml_nesting()
    gen_deep_intrinsic_resolution()
    gen_independent_conditions_list_items()
    gen_independent_conditions_properties()
    gen_independent_conditions_object_keys()
    gen_independent_conditions_statements()
    gen_conditional_scenario_correctness()
    gen_yaml_alias_expansion()
    gen_yaml_alias_expanded_depth()
    gen_yaml_shared_sequence_aliases()
    gen_many_property_leaves()


if __name__ == "__main__":
    main()

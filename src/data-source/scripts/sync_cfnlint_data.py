#!/usr/bin/env python3
"""Extract data tables that originate inside cfn-lint's Python rule code.

Some validation data lives in cfn-lint not as JSON files but as Python dicts
embedded in rule classes and the schema layer. This script imports cfn-lint and
emits that data as JSON so the sync pipeline can consume it directly instead of
keeping a hand-copied (and drift-prone) duplicate in data-source/handwritten/.

It produces one raw intermediate in the data-source upstream directory:

  getatt_additions.json
      Per-resource-type GetAtt attribute names beyond the schema's
      readOnlyProperties, applying cfn-lint's checked-in GetAtt expansion rules
      to the resource schemas downloaded by this sync run. The extractor never
      reads cfn-lint's user or machine schema cache. Only the delta over
      readOnlyProperties is written, since the schema already contributes those -
      keeping the file free of duplicated data. The generate phase folds this into
      getatt_attributes.json, so it is never embedded and is not committed.

and three embedded tables in the data-source generated data directory:

  retention_period_requirements.json
      Resource type -> retention-period property names whose absence risks
      silent data expiry (cfn-lint rule RetentionPeriodOnResourceTypes...).

  codepipeline_action_artifact_counts.json
      Owner/Category/Provider -> input/output artifact count bounds for
      AWS::CodePipeline::Pipeline actions (cfn-lint rule PipelineArtifactCounts).
      Keyed on the full Owner/Category/Provider tuple, exactly as cfn-lint keys
      it - a category-only key is ambiguous (e.g. AWS/Deploy/CloudFormation
      allows 0 input artifacts while AWS/Deploy/CodeDeploy requires 1).

  cfnlint_rule_tables.json
      Finite validation catalogs and resource/property routes exposed by
      cfn-lint helpers and rules. Values are read from live rule attributes or
      fail-fast AST extraction when a rule keeps a literal local to a method.

Usage:
    python3 scripts/sync_cfnlint_data.py --cfn-lint-root /path/to/cfn-lint \
        --schema-root /path/to/current/schemas --out /path/to/generated/data \
        --upstream-out /path/to/upstream
"""

import argparse
import ast
import inspect
import json
import sys
import textwrap
from pathlib import Path


def pointer_to_attr(pointer: str) -> str:
    """Convert a `/properties/Foo/Bar` JSON pointer to `Foo.Bar` attribute form."""
    property_pointer = pointer.removeprefix("/properties/")
    if property_pointer == pointer or not property_pointer:
        raise ValueError(f"GetAtt property pointer must start with '/properties/': {pointer!r}")
    return ".".join(property_pointer.split("/"))


def read_module_assignment(module_path: Path, assignment_name: str):
    syntax_tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=str(module_path))
    assignments = []
    for statement in syntax_tree.body:
        if isinstance(statement, ast.Assign):
            targets = statement.targets
        elif isinstance(statement, ast.AnnAssign):
            targets = [statement.target]
        else:
            continue
        if any(isinstance(target, ast.Name) and target.id == assignment_name for target in targets):
            assignments.append(ast.literal_eval(statement.value))
    if len(assignments) != 1:
        raise ValueError(f"expected one {assignment_name} assignment in {module_path}, found {len(assignments)}")
    return assignments[0]


def read_getatt_sources(cfn_lint_root: Path) -> tuple[list[str], dict[str, list[str]]]:
    getatt_module = cfn_lint_root / "src/cfnlint/schema/_getatts.py"
    all_property_types = read_module_assignment(getatt_module, "_all_property_types")
    exceptions = read_module_assignment(getatt_module, "_exceptions")
    if not isinstance(all_property_types, list) or not all(isinstance(type_name, str) for type_name in all_property_types):
        raise ValueError(f"_all_property_types in {getatt_module} must be a string list")
    if not isinstance(exceptions, dict) or not all(
        isinstance(type_name, str)
        and isinstance(attributes, list)
        and all(isinstance(attribute, str) for attribute in attributes)
        for type_name, attributes in exceptions.items()
    ):
        raise ValueError(f"_exceptions in {getatt_module} must map strings to string lists")
    return all_property_types, exceptions


def synced_schema_path(schema_root: Path, type_name: str) -> Path:
    filename = type_name.replace("::", "-").lower() + ".json"
    return schema_root / filename


def decode_pointer_segment(segment: str) -> str:
    return segment.replace("~1", "/").replace("~0", "~")


def resolve_local_reference(schema: dict, reference: str) -> dict:
    if not reference.startswith("#/"):
        raise ValueError(f"GetAtt schema contains unsupported reference {reference!r}")
    referenced_schema = schema
    for raw_segment in reference[2:].split("/"):
        segment = decode_pointer_segment(raw_segment)
        if not isinstance(referenced_schema, dict) or segment not in referenced_schema:
            raise ValueError(f"GetAtt schema reference {reference!r} does not exist")
        referenced_schema = referenced_schema[segment]
    if not isinstance(referenced_schema, dict):
        raise ValueError(f"GetAtt schema reference {reference!r} does not resolve to an object")
    return referenced_schema


def schema_types(schema_node: dict) -> list[str]:
    declared_types = schema_node.get("type")
    if declared_types is None:
        return []
    if isinstance(declared_types, str):
        return [declared_types]
    if isinstance(declared_types, list) and all(isinstance(type_name, str) for type_name in declared_types):
        return declared_types
    raise ValueError("GetAtt schema type must be a string or string list")


def getatt_attributes_for_schema_node(resource_schema: dict, schema_node: dict, pointer: str) -> set[str]:
    attributes: set[str] = set()
    resolving_references: set[str] = set()

    def collect(current_schema: dict, current_pointer: str) -> None:
        declared_types = schema_types(current_schema)
        if "object" in declared_types:
            properties = current_schema.get("properties", {})
            if not isinstance(properties, dict):
                raise ValueError(f"GetAtt object at {current_pointer} has non-object properties")
            for property_name, property_schema in properties.items():
                if not isinstance(property_name, str) or not isinstance(property_schema, dict):
                    raise ValueError(f"GetAtt object at {current_pointer} has a malformed property")
                collect(property_schema, f"{current_pointer}/{property_name}")
            return
        if "array" in declared_types:
            items = current_schema.get("items", {})
            if not isinstance(items, dict):
                raise ValueError(f"GetAtt array at {current_pointer} has non-object items")
            if items.get("type") in ["object", "array"]:
                return
            attributes.add(pointer_to_attr(current_pointer))
            return
        reference = current_schema.get("$ref")
        if reference is not None:
            if not isinstance(reference, str):
                raise ValueError(f"GetAtt schema reference at {current_pointer} must be a string")
            if reference in resolving_references:
                raise ValueError(f"GetAtt schema contains a cyclic reference {reference!r}")
            resolving_references.add(reference)
            collect(resolve_local_reference(resource_schema, reference), current_pointer)
            resolving_references.remove(reference)
            return
        attributes.add(pointer_to_attr(current_pointer))

    collect(schema_node, pointer)
    return attributes


def read_only_attributes(resource_schema: dict) -> set[str]:
    read_only_pointers = resource_schema.get("readOnlyProperties", [])
    if not isinstance(read_only_pointers, list) or not all(isinstance(pointer, str) for pointer in read_only_pointers):
        raise ValueError("GetAtt schema readOnlyProperties must be a string list")
    return {pointer_to_attr(pointer) for pointer in read_only_pointers}


def extract_getatt_additions(cfn_lint_root: Path, schema_root: Path) -> tuple[dict[str, list[str]], list[dict[str, str]]]:
    """Compute cfn-lint's extra GetAtt attributes from this run's downloaded schemas."""
    all_property_types, exceptions = read_getatt_sources(cfn_lint_root)
    additions: dict[str, list[str]] = {}
    pruned_mappings: list[dict[str, str]] = []
    for type_name in sorted(set(all_property_types) | set(exceptions)):
        schema_path = synced_schema_path(schema_root, type_name)
        if not schema_path.is_file():
            mapping_sources = []
            if type_name in all_property_types:
                mapping_sources.append("all_property_types")
            if type_name in exceptions:
                mapping_sources.append("exceptions")
            pruned_mappings.append(
                {
                    "source": "getatt_rules",
                    "resource_type": type_name,
                    "mapping": "+".join(mapping_sources),
                    "reason": "resource type is absent from downloaded schemas",
                }
            )
            print(f"  warning: skipping {type_name}: downloaded schema is absent at {schema_path}", file=sys.stderr)
            continue
        resource_schema = json.loads(schema_path.read_text(encoding="utf-8"))
        if not isinstance(resource_schema, dict):
            raise ValueError(f"downloaded GetAtt schema {schema_path} must be an object")
        if resource_schema.get("typeName") != type_name:
            raise ValueError(
                f"downloaded GetAtt schema {schema_path} declares {resource_schema.get('typeName')!r}, expected {type_name!r}"
            )

        full_attributes: set[str] = set()
        if type_name in all_property_types:
            properties = resource_schema.get("properties", {})
            if not isinstance(properties, dict):
                raise ValueError(f"downloaded GetAtt schema {schema_path} has non-object properties")
            for property_name, property_schema in properties.items():
                if not isinstance(property_name, str) or not isinstance(property_schema, dict):
                    raise ValueError(f"downloaded GetAtt schema {schema_path} has a malformed property")
                full_attributes.update(
                    getatt_attributes_for_schema_node(
                        resource_schema,
                        property_schema,
                        f"/properties/{property_name}",
                    )
                )
        else:
            full_attributes.update(exceptions.get(type_name, []))
            full_attributes.update(read_only_attributes(resource_schema))

        additional_attributes = sorted(full_attributes - read_only_attributes(resource_schema))
        if additional_attributes:
            additions[type_name] = additional_attributes
    return additions, pruned_mappings


def extract_retention_requirements() -> dict:
    """Resource type -> list of retention-period property names (cfn-lint I-rule)."""
    from cfnlint.rules.resources.RetentionPeriodOnResourceTypesWithAutoExpiringContent import (
        RetentionPeriodOnResourceTypesWithAutoExpiringContent,
    )

    rule = RetentionPeriodOnResourceTypesWithAutoExpiringContent()
    requirements: dict[str, list[str]] = {}
    for type_name, properties in rule._properties.items():
        attrs = [p["Attribute"] for p in properties if p.get("Attribute")]
        if attrs:
            requirements[type_name] = attrs
    return requirements


def extract_codepipeline_artifact_counts() -> dict:
    """Owner/Category/Provider -> artifact count bounds (cfn-lint E-rule).

    The key is the full `Owner/Category/Provider` tuple joined by '/', matching
    how cfn-lint resolves an action's constraints. All bounds in cfn-lint are
    explicit; a missing minItems means 0 and every entry has a maxItems.
    """
    from cfnlint.rules.resources.codepipeline.PipelineArtifactCounts import (
        PipelineArtifactCounts,
    )

    counts = PipelineArtifactCounts()._artifact_counts
    flat: dict[str, dict] = {}
    for owner, categories in counts.items():
        for category, providers in categories.items():
            for provider, spec in providers.items():
                inputs = spec.get("InputArtifacts", {})
                outputs = spec.get("OutputArtifacts", {})
                flat[f"{owner}/{category}/{provider}"] = {
                    "min_input": inputs.get("minItems", 0),
                    "max_input": inputs["maxItems"],
                    "min_output": outputs.get("minItems", 0),
                    "max_output": outputs["maxItems"],
                }
    return flat


def extract_local_list(function, variable_name: str) -> list[str]:
    """Extract one literal string list assigned inside a cfn-lint function."""
    syntax_tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
    matches: list[list[str]] = []
    for node in ast.walk(syntax_tree):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if not any(isinstance(target, ast.Name) and target.id == variable_name for target in targets):
            continue
        value = ast.literal_eval(node.value)
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise ValueError(f"{variable_name} must be a literal string list")
        matches.append(value)
    if len(matches) != 1:
        raise ValueError(f"expected one {variable_name} assignment, found {len(matches)}")
    return matches[0]


def extract_enum_list(function) -> list[str]:
    """Extract the single literal `enum` list embedded in a rule validator."""
    syntax_tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
    matches: list[list[str]] = []
    for node in ast.walk(syntax_tree):
        if not isinstance(node, ast.Dict):
            continue
        for key, value in zip(node.keys, node.values):
            if not isinstance(key, ast.Constant) or key.value != "enum":
                continue
            enum_values = ast.literal_eval(value)
            if not isinstance(enum_values, list) or not all(isinstance(item, str) for item in enum_values):
                raise ValueError("enum must be a literal string list")
            matches.append(enum_values)
    if len(matches) != 1:
        raise ValueError(f"expected one enum list, found {len(matches)}")
    return matches[0]


def extract_membership_string_list(function) -> list[str]:
    """Extract the single literal string list used by a membership comparison."""
    syntax_tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
    matches: list[list[str]] = []
    for node in ast.walk(syntax_tree):
        if not isinstance(node, ast.Compare) or not any(isinstance(operator, (ast.In, ast.NotIn)) for operator in node.ops):
            continue
        for comparator in node.comparators:
            if not isinstance(comparator, (ast.List, ast.Tuple, ast.Set)):
                continue
            values = ast.literal_eval(comparator)
            if not isinstance(values, (list, tuple, set)) or not all(isinstance(item, str) for item in values):
                raise ValueError("membership values must be literal strings")
            matches.append(list(values))
    if len(matches) != 1:
        raise ValueError(f"expected one membership string list, found {len(matches)}")
    return matches[0]


def extract_startswith_predicates(function) -> tuple[list[str], list[str]]:
    """Extract list-driven and direct string prefixes passed to `startswith`."""
    syntax_tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
    list_prefixes: list[list[str]] = []
    direct_prefixes: list[str] = []
    for node in ast.walk(syntax_tree):
        if isinstance(node, ast.GeneratorExp):
            for generator in node.generators:
                if not isinstance(generator.iter, (ast.List, ast.Tuple, ast.Set)):
                    continue
                values = ast.literal_eval(generator.iter)
                if isinstance(values, (list, tuple, set)) and all(isinstance(item, str) for item in values):
                    list_prefixes.append(list(values))
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "startswith"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            direct_prefixes.append(node.args[0].value)
    if len(list_prefixes) > 1:
        raise ValueError(f"expected at most one startswith prefix list, found {len(list_prefixes)}")
    return (list_prefixes[0] if list_prefixes else []), direct_prefixes


def extract_previous_generation_routes(rule_class) -> list[str]:
    """Extract both flat and nested resource/property paths checked by the rule."""
    syntax_tree = ast.parse(textwrap.dedent(inspect.getsource(rule_class.match)))
    routes: list[str] = []
    for node in ast.walk(syntax_tree):
        if not isinstance(node, ast.For) or not isinstance(node.iter, (ast.List, ast.Tuple)):
            continue
        try:
            route_tuples = ast.literal_eval(node.iter)
        except (ValueError, TypeError):
            continue
        if not isinstance(route_tuples, list) or not route_tuples:
            continue
        if all(isinstance(route, tuple) and len(route) == 2 for route in route_tuples):
            routes.extend(f"Resources/{resource_type}/Properties/{property}" for resource_type, property in route_tuples)
        elif all(isinstance(route, tuple) and len(route) == 3 for route in route_tuples):
            routes.extend(
                f"Resources/{resource_type}/Properties/{parent}/{property}"
                for resource_type, parent, property in route_tuples
            )
    if not routes:
        raise ValueError("previous-generation instance rule has no literal routes")
    return routes


def extract_previous_generation_pattern(rule_class) -> str:
    """Extract the regular expression passed to the previous-generation check."""
    check = rule_class._PreviousGenerationInstanceType__is_previous_generation_instance_type
    syntax_tree = ast.parse(textwrap.dedent(inspect.getsource(check)))
    matches: list[str] = []
    for node in ast.walk(syntax_tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute) or node.func.attr != "search":
            continue
        if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            matches.append(node.args[0].value)
    if len(matches) != 1:
        raise ValueError(f"expected one previous-generation regex, found {len(matches)}")
    return matches[0]


def extract_update_policy_resource_types(cfn_lint_root: Path) -> list[str]:
    """Extract the resource-type enum from cfn-lint's UpdatePolicy schema."""
    schema_path = cfn_lint_root / "src/cfnlint/data/schemas/other/resources/update_policy.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    matches: list[list[str]] = []
    for clause in schema.get("allOf", []):
        candidate = clause.get("if", {}).get("properties", {}).get("Type", {}).get("enum")
        if isinstance(candidate, list) and all(isinstance(item, str) for item in candidate):
            matches.append(candidate)
    if not matches:
        raise ValueError("UpdatePolicy schema has no resource-type enum")
    largest_size = max(len(candidate) for candidate in matches)
    largest_matches = [candidate for candidate in matches if len(candidate) == largest_size]
    if len(largest_matches) != 1:
        raise ValueError(f"expected one complete UpdatePolicy resource-type enum, found {len(largest_matches)}")
    return largest_matches[0]


def extract_rule_tables(cfn_lint_root: Path) -> dict:
    """Extract finite validation tables owned by cfn-lint rules and helpers."""
    from cfnlint import helpers
    from cfnlint.rules.parameters.DynamicReferenceSecret import DynamicReferenceSecret
    from cfnlint.rules.resources.PreviousGenerationInstanceType import PreviousGenerationInstanceType
    from cfnlint.rules.resources.apigateway.RestApiMixingDefinitions import RestApiMixingDefinitions
    from cfnlint.rules.resources.ectwo.EbsIopsIgnored import EbsIopsIgnored, _no_iops_volume_types
    from cfnlint.rules.resources.iam.ResourcePolicy import ResourcePolicy
    from cfnlint.rules.resources.lmbd.SnapStartEnabled import SnapStartEnabled
    from cfnlint.rules.resources.lmbd.SnapStartSupported import SnapStartSupported
    from cfnlint.rules.resources.lmbd.ZipPackageRequiredProperties import ZipPackageRequiredProperties
    from cfnlint.rules.resources.properties.ImageId import ImageId
    from cfnlint.rules.resources.properties.Password import Password

    image_id_rule = ImageId()
    snapstart_rule = SnapStartSupported()
    api_gateway_rule = RestApiMixingDefinitions()
    snapstart_runtime_prefixes, snapstart_unsupported_runtime_prefixes = extract_startswith_predicates(
        snapstart_rule._is_runtime_valid
    )
    snapstart_recommendation_list_prefixes, snapstart_recommendation_runtime_prefixes = extract_startswith_predicates(
        SnapStartEnabled.validate
    )
    if snapstart_recommendation_list_prefixes:
        raise ValueError("SnapStart recommendation predicate unexpectedly uses a prefix list")

    return {
        "api_gateway_mixing_resource_types": api_gateway_rule._mix_types,
        "ebs_iops_ignored_volume_types": sorted(_no_iops_volume_types),
        "ebs_iops_property_paths": EbsIopsIgnored().keywords,
        "image_id_parameter_types": extract_enum_list(image_id_rule.validate),
        "image_id_property_paths": image_id_rule.keywords,
        "lambda_zip_required_properties": extract_local_list(
            ZipPackageRequiredProperties.match, "required_properties"
        ),
        "package_property_paths": sorted(helpers.TEMPLATED_PROPERTY_CFN_PATHS),
        "password_property_names": extract_local_list(Password.match, "password_properties"),
        "previous_generation_instance_pattern": extract_previous_generation_pattern(PreviousGenerationInstanceType),
        "previous_generation_instance_property_paths": extract_previous_generation_routes(
            PreviousGenerationInstanceType
        ),
        "resource_policy_paths": ResourcePolicy().keywords,
        "secret_dynamic_reference_property_paths": DynamicReferenceSecret().keywords,
        "snapstart_recommendation_excluded_runtimes": extract_membership_string_list(SnapStartEnabled.validate),
        "snapstart_recommendation_runtime_prefixes": snapstart_recommendation_runtime_prefixes,
        "snapstart_runtime_prefixes": snapstart_runtime_prefixes,
        "snapstart_supported_regions": snapstart_rule.regions,
        "snapstart_unsupported_runtime_prefixes": snapstart_unsupported_runtime_prefixes,
        "snapstart_unsupported_runtimes": extract_membership_string_list(snapstart_rule._is_runtime_valid),
        "snapshot_capable_resource_types": sorted(helpers.valid_snapshot_types),
        "update_policy_resource_types": extract_update_policy_resource_types(cfn_lint_root),
        "valid_parameter_types": sorted(helpers.VALID_PARAMETER_TYPES),
    }


def write_json(path: Path, key: str, value) -> None:
    path.write_text(json.dumps({key: value}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"  wrote {path.name} ({len(value)} entries)")


def load_cfn_lint_checkout(source_directory: Path) -> str:
    expected = source_directory / "cfnlint" / "__init__.py"
    if not expected.is_file():
        raise ValueError(f"cfn-lint checkout does not contain the Python package at {expected}")
    sys.path.insert(0, str(source_directory))
    import cfnlint

    if not cfnlint.__file__ or not expected.samefile(cfnlint.__file__):
        raise ValueError(f"imported cfn-lint from {cfnlint.__file__}, expected {expected}")
    from cfnlint.version import __version__

    return __version__


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract data tables from cfn-lint Python rule code")
    parser.add_argument("--cfn-lint-root", required=True, type=Path, help="Path to the cfn-lint repo root")
    parser.add_argument(
        "--schema-root",
        required=True,
        type=Path,
        help="Path to the current sync's downloaded resource schemas",
    )
    parser.add_argument("--out", required=True, type=Path, help="Output directory for embedded tables (generated data dir)")
    parser.add_argument(
        "--upstream-out",
        required=True,
        type=Path,
        help="Output directory for the raw getatt_additions intermediate (upstream dir)",
    )
    args = parser.parse_args()

    src = args.cfn_lint_root / "src"
    if not src.exists():
        print(f"error: cfn-lint src not found at {src}", file=sys.stderr)
        return 2
    if not args.schema_root.is_dir():
        print(f"error: downloaded schema root not found at {args.schema_root}", file=sys.stderr)
        return 2
    load_cfn_lint_checkout(src)

    args.out.mkdir(parents=True, exist_ok=True)
    args.upstream_out.mkdir(parents=True, exist_ok=True)

    print(f"Extracting cfn-lint data tables from {args.cfn_lint_root}")
    getatt_additions, getatt_pruned_mappings = extract_getatt_additions(args.cfn_lint_root, args.schema_root)
    getatt_path = args.upstream_out / "getatt_additions.json"
    getatt_path.write_text(
        json.dumps(
            {"getatt_additions": getatt_additions, "pruned_mappings": getatt_pruned_mappings},
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"  wrote {getatt_path.name} ({len(getatt_additions)} entries)")
    write_json(
        args.out / "retention_period_requirements.json",
        "retention_period_requirements",
        extract_retention_requirements(),
    )
    write_json(
        args.out / "codepipeline_action_artifact_counts.json",
        "codepipeline_action_artifact_counts",
        extract_codepipeline_artifact_counts(),
    )
    write_json(
        args.out / "cfnlint_rule_tables.json",
        "cfnlint_rule_tables",
        extract_rule_tables(args.cfn_lint_root),
    )
    print("Done")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Extract cfn-lint JSON-schema extension targets and rule ownership."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
from typing import Any


def dotted_name(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def literal_value(node: ast.AST | None, constants: dict[str, Any], default: Any = None) -> Any:
    if node is None:
        return default
    if isinstance(node, ast.Name) and node.id in constants:
        return constants[node.id]
    return ast.literal_eval(node)


def module_constants(tree: ast.Module) -> dict[str, Any]:
    constants: dict[str, Any] = {}
    for statement in tree.body:
        if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
            continue
        target = statement.targets[0]
        if not isinstance(target, ast.Name):
            continue
        try:
            constants[target.id] = ast.literal_eval(statement.value)
        except (TypeError, ValueError):
            continue
    return constants


def class_rule_id(class_node: ast.ClassDef) -> str | None:
    for statement in class_node.body:
        if not isinstance(statement, ast.Assign):
            continue
        if any(isinstance(target, ast.Name) and target.id == "id" for target in statement.targets):
            value = ast.literal_eval(statement.value)
            return value if isinstance(value, str) else None
    return None


def extension_calls(class_node: ast.ClassDef) -> list[ast.Call]:
    calls: list[ast.Call] = []
    for statement in class_node.body:
        if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)) or statement.name != "__init__":
            continue
        for node in ast.walk(statement):
            if not isinstance(node, ast.Call):
                continue
            keyword_map = {keyword.arg: keyword.value for keyword in node.keywords if keyword.arg}
            if "schema_details" in keyword_map:
                calls.append(node)
    return calls


def add_entries(
    entries: list[dict[str, Any]],
    schemas_root: Path,
    resources_root: Path,
    source: Path,
    rule_id: str,
    source_directory: str,
    filename: str,
    keywords: list[str],
    all_matches: bool,
) -> None:
    schema_path = schemas_root / source_directory / filename
    if not schema_path.is_file():
        raise FileNotFoundError(f"{source}: extension schema does not exist: {schema_path}")
    for keyword in keywords:
        parts = keyword.split("/")
        if len(parts) < 2 or parts[0] != "Resources":
            raise ValueError(f"{source}: unsupported extension keyword path: {keyword!r}")
        resource_type = parts[1]
        target = parts[2:]
        if target and target[0] == "Properties":
            target = target[1:]
        entries.append(
            {
                "resourceType": resource_type,
                "targetPath": target,
                "ruleId": rule_id,
                "allMatches": all_matches,
                "source": str(source.relative_to(resources_root)),
                "sourceDirectory": source_directory,
                "filename": filename,
            }
        )


def extract(root: Path, data_document_suffixes: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    resources_root = root / "src" / "cfnlint" / "rules" / "resources"
    schemas_root = root / "src" / "cfnlint" / "data" / "schemas" / "extensions"
    if not resources_root.is_dir() or not schemas_root.is_dir():
        raise FileNotFoundError(f"{root}: expected cfn-lint resource rules and extension schemas")
    entries: list[dict[str, Any]] = []
    rule_source_digests = {}
    for source in sorted(resources_root.rglob("*.py")):
        source_text = source.read_text(encoding="utf-8")
        tree = ast.parse(source_text, filename=str(source))
        constants = module_constants(tree)
        for class_node in (node for node in tree.body if isinstance(node, ast.ClassDef)):
            rule_id = class_rule_id(class_node)
            if not rule_id:
                continue
            key = str(source.relative_to(resources_root)), rule_id
            rule_source_digests[key] = hashlib.sha256(source_text.encode()).hexdigest()
            for call in extension_calls(class_node):
                keyword_map = {keyword.arg: keyword.value for keyword in call.keywords if keyword.arg}
                schema_details = keyword_map["schema_details"]
                if not isinstance(schema_details, ast.Call):
                    raise ValueError(f"{source}:{class_node.name}: schema_details must be a constructor call")
                details = {keyword.arg: keyword.value for keyword in schema_details.keywords if keyword.arg}
                module_node = details.get("module") or (schema_details.args[0] if schema_details.args else None)
                filename_node = details.get("filename") or (schema_details.args[1] if len(schema_details.args) > 1 else None)
                keywords_node = keyword_map.get("keywords") or (call.args[0] if call.args else None)
                try:
                    filename = literal_value(filename_node, constants)
                    keywords = literal_value(keywords_node, constants)
                    all_matches = literal_value(keyword_map.get("all_matches"), constants, False)
                except (TypeError, ValueError, SyntaxError) as error:
                    raise ValueError(f"{source}:{class_node.name}: extension arguments must be literals") from error
                module_name = dotted_name(module_node)
                if isinstance(module_name, str) and ".schemas.extensions." not in module_name:
                    continue
                if not isinstance(filename, str) or not isinstance(module_name, str) or not isinstance(keywords, list):
                    raise ValueError(f"{source}:{class_node.name}: extension module, filename, or keywords have invalid types")
                if not all(isinstance(keyword, str) for keyword in keywords):
                    raise ValueError(f"{source}:{class_node.name}: extension keywords must be strings")
                if not isinstance(all_matches, bool):
                    raise ValueError(f"{source}:{class_node.name}: all_matches must be a boolean")
                add_entries(
                    entries,
                    schemas_root,
                    resources_root,
                    source,
                    rule_id,
                    module_name.rsplit(".", 1)[-1],
                    filename,
                    keywords,
                    all_matches,
                )

    ebs_source = resources_root / "ectwo" / "Ebs.py"
    # E3671 selects its schema in validate(), outside the declarative extension API.
    # Recheck that dispatch before reusing the two targets below with a new checkout.
    source_text = ebs_source.read_text(encoding="utf-8")
    ebs = ast.parse(source_text)
    ebs_class = next(
        (node for node in ebs.body if isinstance(node, ast.ClassDef) and class_rule_id(node) == "E3671"),
        None,
    )
    if ebs_class is None:
        raise ValueError(f"{ebs_source}: E3671 declaration is missing")
    dispatch = {
        method.name: [ast.get_source_segment(source_text, statement) for statement in method.body]
        for method in ebs_class.body
        if isinstance(method, ast.FunctionDef) and method.name in {"__init__", "validate"}
    }
    digest = hashlib.sha256(json.dumps(dispatch, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    launch_target = "Resources/AWS::AutoScaling::LaunchConfiguration/Properties/BlockDeviceMappings/*/Ebs"
    instance_target = "Resources/AWS::EC2::Instance/Properties/BlockDeviceMappings/*/Ebs"
    reviewed_dispatch = "065b6d5c6e3df52dc8d7f7e8c03d53170c475a9c56eb232b91c2ff13eeb3ccf4"
    if module_constants(ebs).get("_launch_configuration") != launch_target or digest != reviewed_dispatch:
        raise ValueError(f"{ebs_source}: review E3671 target and schema selection before updating its extractor")
    add_entries(
        entries,
        schemas_root,
        resources_root,
        ebs_source,
        "E3671",
        "aws_autoscaling_launchconfiguration",
        "blockdevicemappings.json",
        [launch_target],
        False,
    )
    add_entries(
        entries,
        schemas_root,
        resources_root,
        ebs_source,
        "E3671",
        "aws_ec2_instance",
        "blockdevicemappings.json",
        [instance_target],
        False,
    )

    unique = {}
    duplicates = []
    for entry in entries:
        if Path(entry["filename"]).stem.endswith(data_document_suffixes):
            continue
        key = (entry["resourceType"], tuple(entry["targetPath"]), entry["ruleId"], entry["filename"])
        if key in unique:
            if entry != unique[key]:
                raise ValueError(f"conflicting extension declarations for {key}")
            duplicates.append(key)
        unique[key] = entry
    # I3013 lists this identical keyword twice in one registration in v1.64.0.
    if duplicates != [("AWS::RDS::DBInstance", (), "I3013", "backupretentionperiod.json")]:
        raise ValueError(f"changed duplicate extension declarations: {duplicates}")
    result = list(unique.values())
    result.sort(key=lambda entry: (entry["resourceType"], entry["targetPath"], entry["ruleId"], entry["filename"]))
    for entry in result:
        entry["ruleSourceSha256"] = rule_source_digests[entry["source"], entry["ruleId"]]
        schema_path = schemas_root / entry["sourceDirectory"] / entry["filename"]
        entry["schema"] = json.loads(schema_path.read_text(encoding="utf-8"))
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cfn-lint-root", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--data-document-suffixes", nargs="+", default=(),
        help="File stem suffixes extracted separately as data tables",
    )
    args = parser.parse_args()
    entries = extract(args.cfn_lint_root, tuple(args.data_document_suffixes))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({"extensions": entries}, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

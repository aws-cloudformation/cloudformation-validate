package resources

import rego.v1

# The SAM transform maps InlineCode to Lambda Code.ZipFile.
violation contains make_diag_at_source_conditional("E3677", "ERROR", name,
    runtime_path, scenario_source_path(name, runtime_path, conditions),
    sprintf("Runtime '%s' is not supported with %s - use nodejs or python", [runtime, inline_property]), "", conditions) if {
    cfn_rule_active("E3677")
    some resource_type, inline_property in {"AWS::Lambda::Function": "Code.ZipFile", "AWS::Serverless::Function": "InlineCode"}
    some name in resources_of_type(resource_type)
    code_path := sprintf("Properties.%s", [inline_property])
    has_property(name, code_path)
    runtime_path := "Properties.Runtime"
    some runtime_scenario in resolve_scenarios(name, runtime_path)
    runtime := runtime_scenario.value
    is_string(runtime)
    not startswith(runtime, "nodejs")
    not startswith(runtime, "python")
    not startswith(runtime, "{ref:")
    not scenario_uses_unresolved_parameter(name, runtime_path, runtime_scenario.conditions)
    not scenario_uses_pseudo_parameter(name, runtime_path, runtime_scenario.conditions)
    some code_conditions in property_presence_scenarios(name, code_path)
    conditions := _scenario_conditions_provably_merged(name, runtime_scenario.conditions, code_conditions)
}

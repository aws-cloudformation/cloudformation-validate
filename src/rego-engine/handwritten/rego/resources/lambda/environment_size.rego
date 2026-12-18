package resources

import rego.v1

# count reports UTF-16 code units, so the UTF-8 length adds one byte for every
# two-byte character and two bytes for every character beyond those.
_utf8_byte_length(text) := (count(text) + count(regex.find_n(`[\x{80}-\x{7FF}]`, text, -1))) + (2 * count(regex.find_n(`[\x{800}-\x{10FFFF}]`, text, -1)))

# The variables of one authored alternative of the environment whose values are
# literal strings. A value selected by a nested condition or supplied by a
# parameter or intrinsic function is unknown before deployment and is left out, so
# the encoding measured from these variables is never larger than the deployed one.
_lambda_literal_environment_variables(name, variables, conditions) := {variable: value |
    some variable, value in variables
    is_string(value)
    value_path := scenario_source_path(name, sprintf("Properties.Environment.Variables.%s", [variable]), conditions)
    not is_from_intrinsic(name, value_path)
    not is_from_parameter(name, value_path)
}

# Lambda limits the environment variables to 4 KB measured as the UTF-8 bytes of
# their compact JSON encoding, so quotes, colons, commas, and braces count toward
# the limit along with the names and values. Each authored alternative of the
# variable map is measured for the reachable deployments that select it.
violation contains make_diag_at_source_conditional("E3697", "ERROR", name,
    "Properties.Environment.Variables",
    source_path,
    sprintf("Environment variables total %d bytes, which exceeds the 4 KB (4096 bytes) limit", [encoded_size]),
    "Reduce the environment variables, for example by storing large values in Parameter Store",
    conditions,
) if {
    cfn_rule_active("E3697")
    some resource_type in _lambda_function_resource_types
    some name in resources_of_type(resource_type)
    some alternative in outer_scenarios(name, "Properties.Environment.Variables")
    is_object(alternative.value)
    conditions := _resource_scenario_provable_conditions(name, alternative.conditions)
    encoded_size := _utf8_byte_length(json.marshal(_lambda_literal_environment_variables(name, alternative.value, conditions)))
    encoded_size > 4096
    source_path := scenario_source_path(name, "Properties.Environment.Variables", conditions)
}

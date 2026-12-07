package resources

import rego.v1

_code_point_count(text) := count(split(text, ""))

_lambda_layer_region_applies(_) if {
    input_region() == null
}

_lambda_layer_region_applies(region) if {
    input_region() == region
}

# A function can only use layers from its own partition and Region, so the longest
# acceptable layer ARN is measured with the partition and Region the ARN names.
# When a Region is configured, a layer from another Region cannot be used at all
# and its length is not judged. Each reachable deployment is judged on the layer
# ARN it selects.
violation contains make_diag_at_source_conditional("E3716", "ERROR", name,
    layer_path,
    source_path,
    sprintf("'%s' is longer than %d in '%s'", [layer_arn.value, max_length, region]),
    sprintf("Use a layer version ARN of at most %d characters", [max_length]),
    conditions,
) if {
    cfn_rule_active("E3716")
    some resource_type in _lambda_function_resource_types
    some name in resources_of_type(resource_type)
    some layer in _list_item_scenarios(name, "Properties.Layers")
    layer_path := layer.path
    some layer_arn in _literal_string_scenarios(name, layer_path)
    arn_fields := split(layer_arn.value, ":")
    count(arn_fields) >= 4
    arn_fields[0] == "arn"
    region := arn_fields[3]
    _lambda_layer_region_applies(region)
    max_length := (176 + _code_point_count(arn_fields[1])) + _code_point_count(region)
    _code_point_count(layer_arn.value) > max_length
    conditions := _scenario_conditions_provably_merged(name, layer.conditions, layer_arn.conditions)
    source_path := scenario_source_path(name, layer_path, conditions)
}

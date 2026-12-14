package resources

import rego.v1

_code_point_count(text) := count(split(text, ""))

# The Region and maximum layer ARN length to use for a literal. A configured
# Region determines both, whatever the ARN names.
_lambda_layer_deployment_region_and_limit(_) := [region, max_length] if {
    region := input_region()
    region != null
    partition := partition_for_region(region)
    max_length := (176 + _code_point_count(partition)) + _code_point_count(region)
}

_lambda_layer_arn_region(layer_arn) := arn_fields[3] if {
    arn_fields := split(layer_arn, ":")
    count(arn_fields) >= 4
    arn_fields[0] == "arn"
}

# A known ARN Region determines its real partition rather than trusting the
# authored partition field.
_lambda_layer_deployment_region_and_limit(layer_arn) := [region, max_length] if {
    input_region() == null
    region := _lambda_layer_arn_region(layer_arn)
    is_valid_region(region)
    partition := partition_for_region(region)
    max_length := (176 + _code_point_count(partition)) + _code_point_count(region)
}

# Two hundred characters is the longest limit of any known Region. Using it for
# an unknown ARN Region reports only values that no deployable Region can accept.
_lambda_layer_deployment_region_and_limit(layer_arn) := [region, 200] if {
    input_region() == null
    region := _lambda_layer_arn_region(layer_arn)
    not is_valid_region(region)
}

# The longest acceptable layer ARN depends on the partition and Region the
# function deploys to. Each reachable deployment is judged on the layer ARN it
# selects.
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
    [region, max_length] := _lambda_layer_deployment_region_and_limit(layer_arn.value)
    _code_point_count(layer_arn.value) > max_length
    conditions := _scenario_conditions_provably_merged(name, layer.conditions, layer_arn.conditions)
    source_path := scenario_source_path(name, layer_path, conditions)
}

package resources

import rego.v1

_code_point_count(text) := count(split(text, ""))

# The partition and Region a layer ARN is measured against: the configured Region
# and its partition when a Region is configured, whatever Region the layer names.
_lambda_layer_deployment_partition_and_region(_) := [partition_for_region(region), region] if {
    region := input_region()
    region != null
}

# With no Region configured the deployment Region is unknown, so a layer ARN is
# measured with the partition and Region it names itself.
_lambda_layer_deployment_partition_and_region(layer_arn) := [arn_fields[1], arn_fields[3]] if {
    input_region() == null
    arn_fields := split(layer_arn, ":")
    count(arn_fields) >= 4
    arn_fields[0] == "arn"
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
    [partition, region] := _lambda_layer_deployment_partition_and_region(layer_arn.value)
    max_length := (176 + _code_point_count(partition)) + _code_point_count(region)
    _code_point_count(layer_arn.value) > max_length
    conditions := _scenario_conditions_provably_merged(name, layer.conditions, layer_arn.conditions)
    source_path := scenario_source_path(name, layer_path, conditions)
}

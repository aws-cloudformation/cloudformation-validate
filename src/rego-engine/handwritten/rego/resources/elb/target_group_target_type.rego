package resources

import rego.v1

# A Lambda target group has no network address of its own, so the listener
# settings that describe one are rejected for it and required for every other
# target type.
_target_group_network_properties := {"Port", "Protocol", "VpcId"}

_lambda_target_group_rejected_properties := {
    "HealthCheckPort",
    "HealthCheckProtocol",
    "Port",
    "Protocol",
    "ProtocolVersion",
    "VpcId",
}

violation contains make_diag_at_source_conditional("E3681", "ERROR", name,
    property_path,
    source_path,
    sprintf("'%s' is not allowed when TargetType is 'lambda'", [property_name]),
    sprintf("Remove %s", [property_name]),
    conditions,
) if {
    cfn_rule_active("E3681")
    some name in resources_of_type("AWS::ElasticLoadBalancingV2::TargetGroup")
    some target_type in _literal_string_scenarios(name, "Properties.TargetType")
    target_type.value == "lambda"
    some property_name in _lambda_target_group_rejected_properties
    some conditions in _scenarios_with_property(name, target_type.conditions, property_name)
    property_path := sprintf("Properties.%s", [property_name])
    source_path := scenario_source_path(name, property_path, conditions)
}

violation contains make_diag_at_source_conditional("E3681", "ERROR", name,
    "Properties",
    source_path,
    sprintf("'%s' is a required property when TargetType is '%s'", [property_name, target_type.value]),
    sprintf("Add %s", [property_name]),
    conditions,
) if {
    cfn_rule_active("E3681")
    some name in resources_of_type("AWS::ElasticLoadBalancingV2::TargetGroup")
    some target_type in _literal_string_scenarios(name, "Properties.TargetType")
    target_type.value != "lambda"
    some property_name in _target_group_network_properties
    some conditions in _scenarios_without_property(name, target_type.conditions, property_name)
    source_path := scenario_source_path(name, "Properties", conditions)
}

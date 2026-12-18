package resources

import rego.v1

_http_health_check_protocols := {"HTTP", "HTTPS"}

_non_http_health_check_protocol_scenarios(name) := {protocol |
    some protocol in _literal_string_scenarios(name, "Properties.HealthCheckProtocol")
    not protocol.value in _http_health_check_protocols
}

# Only HTTP and HTTPS health checks read a response code, so a target group whose
# health check uses another protocol rejects a Matcher with codes.
violation contains make_diag_at_source_conditional("E3684", "ERROR", name,
    "Properties.Matcher",
    source_path,
    sprintf("'Matcher' is not allowed when HealthCheckProtocol is '%s'", [protocol.value]),
    "Remove Matcher or use an HTTP or HTTPS health check",
    conditions,
) if {
    cfn_rule_active("E3684")
    some name in resources_of_type("AWS::ElasticLoadBalancingV2::TargetGroup")
    some protocol in _non_http_health_check_protocol_scenarios(name)
    some candidate in properties_scenarios(name, ["Matcher"])
    matcher := object.get(candidate.properties, "Matcher", null)
    is_object(matcher)
    count(matcher) > 0
    conditions := _scenario_conditions_provably_merged(name, protocol.conditions, candidate.conditions)
    source_path := scenario_source_path(name, "Properties.Matcher", conditions)
}

# ProtocolVersion selects an HTTP version for the targets and their health checks.
violation contains make_diag_at_source_conditional("E3684", "ERROR", name,
    "Properties.ProtocolVersion",
    source_path,
    sprintf("'ProtocolVersion' is not allowed when HealthCheckProtocol is '%s'", [protocol.value]),
    "Remove ProtocolVersion or use an HTTP or HTTPS health check",
    conditions,
) if {
    cfn_rule_active("E3684")
    some name in resources_of_type("AWS::ElasticLoadBalancingV2::TargetGroup")
    some protocol in _non_http_health_check_protocol_scenarios(name)
    some conditions in _scenarios_with_property(name, protocol.conditions, "ProtocolVersion")
    source_path := scenario_source_path(name, "Properties.ProtocolVersion", conditions)
}

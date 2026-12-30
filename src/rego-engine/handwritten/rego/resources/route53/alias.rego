package resources

import rego.v1

_alias_record_paths(_, "AWS::Route53::RecordSet") := {"Properties"}

_alias_record_paths(name, "AWS::Route53::RecordSetGroup") := {path |
    some member in list_member_scenarios(name, "Properties.RecordSets")
    path := sprintf("Properties.RecordSets.%d", [member.index])
}

# Only the presence of AliasTarget and TTL matters, including when their values are dynamic.
violation contains make_diag_at_source_conditional("E3029", "ERROR", name,
    path, scenario_source_path(name, path, world), "TTL must not be set when AliasTarget is specified", "", world) if {
    cfn_rule_active("E3029")
    some resource_type in {"AWS::Route53::RecordSet", "AWS::Route53::RecordSetGroup"}
    some name in resources_of_type(resource_type)
    some record in _alias_record_paths(name, resource_type)
    path := sprintf("%s.TTL", [record])
    some alias in property_presence_scenarios(name, sprintf("%s.AliasTarget", [record]))
    some ttl in property_presence_scenarios(name, path)
    world := _scenario_conditions_provably_merged(name, alias, ttl)
}

# Route53 never permits NS or SOA alias records; other types depend on the target and cannot be rejected globally.
violation contains make_diag_at("E3029", "ERROR", name,
    "Properties.AliasTarget",
    sprintf("AliasTarget cannot be used with record type '%s'", [record_type])) if {
    cfn_rule_active("E3029")
    some name in resources_of_type("AWS::Route53::RecordSet")
    some scenario in properties_scenarios(name, ["AliasTarget", "Type"])
    _route53_scenario_reachable(name, scenario.conditions)
    object.get(scenario.properties, "AliasTarget", null) != null
    record_type := object.get(scenario.properties, "Type", null)
    record_type in {"NS", "SOA"}
}

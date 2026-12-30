package resources

import rego.v1

# E3715: VirtualName must match ephemeral[0-23] when Ebs is absent
# Single-wildcard paths
violation contains make_diag_at("E3715", "ERROR", name,
    sprintf("%s.%d.VirtualName", [base_path, i]),
    sprintf("'%s' is not a valid ephemeral device name. Expected format is 'ephemeralN' where N is 0-23", [vname])) if {
    cfn_rule_active("E3715")
    some rtype, base_path in _ebs_bdm_paths
    some name in resources_of_type(rtype)
    bdms := resolve(name, base_path)
    is_array(bdms)
    some i, bdm in bdms
    vname := object.get(bdm, "VirtualName", null)
    vname != null
    is_string(vname)
    object.get(bdm, "Ebs", null) == null
    not regex.match(`^ephemeral([0-9]|1[0-9]|2[0-3])$`, vname)
}

# Double-wildcard ephemeral-device locations (for example, SpotFleet)
violation contains make_diag_at_source_conditional("E3715", "ERROR", name,
    scenario.property_path,
    scenario.source_path,
    sprintf("'%s' is not a valid ephemeral device name. Expected format is 'ephemeralN' where N is 0-23", [vname]),
    "",
    scenario.conditions,
) if {
    cfn_rule_active("E3715")
    some rtype, info in _ebs_double_wildcard
    some name in resources_of_type(rtype)
    some scenario in _double_wildcard_bdm_value_scenarios(name, info)
    vname := object.get(scenario.value, "VirtualName", null)
    vname != null
    is_string(vname)
    object.get(scenario.value, "Ebs", null) == null
    not regex.match(`^ephemeral([0-9]|1[0-9]|2[0-3])$`, vname)
}

# W3698: VirtualName is silently ignored when Ebs is specified in block device mappings
# Single-wildcard paths
violation contains make_diag_at("W3698", "WARN", name,
    sprintf("%s.%d.VirtualName", [base_path, i]),
    "VirtualName is ignored when Ebs is specified") if {
    cfn_rule_active("W3698")
    some rtype, base_path in _ebs_bdm_paths
    some name in resources_of_type(rtype)
    bdms := resolve(name, base_path)
    is_array(bdms)
    some i, bdm in bdms
    object.get(bdm, "VirtualName", null) != null
    object.get(bdm, "Ebs", null) != null
}

# Double-wildcard ignored-VirtualName locations (for example, SpotFleet)
violation contains make_diag_at_source_conditional("W3698", "WARN", name,
    scenario.property_path,
    scenario.source_path,
    "VirtualName is ignored when Ebs is specified",
    "",
    scenario.conditions,
) if {
    cfn_rule_active("W3698")
    some rtype, info in _ebs_double_wildcard
    some name in resources_of_type(rtype)
    some scenario in _double_wildcard_bdm_presence_scenarios(name, info)
    object.get(scenario.value, "VirtualName", null) != null
    object.get(scenario.value, "Ebs", null) != null
}

_double_wildcard_bdm_presence_scenarios(name, info) := {scenario |
    some specification in list_member_scenarios(name, info.outer_prefix)
    mapping_path := sprintf("%s.%d.%s", [info.outer_prefix, specification.index, info.middle_segments])
    some mapping in list_member_scenarios_projected(name, mapping_path, [], ["Ebs", "VirtualName"])
    conditions := _scenario_conditions_provably_merged(name, specification.conditions, mapping.conditions)
    property_path := sprintf("%s.%d.VirtualName", [mapping_path, mapping.index])
    source_mapping_path := scenario_source_path(name, sprintf("%s.%d", [mapping_path, mapping.index]), conditions)
    source_path := sprintf("%s.VirtualName", [source_mapping_path])
    scenario := {
        "value": mapping.value,
        "property_path": property_path,
        "source_path": source_path,
        "conditions": conditions,
    }
}

_double_wildcard_bdm_value_scenarios(name, info) := {scenario |
    some specification in list_member_scenarios(name, info.outer_prefix)
    mapping_path := sprintf("%s.%d.%s", [info.outer_prefix, specification.index, info.middle_segments])
    some mapping in list_member_scenarios_projected(name, mapping_path, ["VirtualName"], ["Ebs"])
    conditions := _scenario_conditions_provably_merged(name, specification.conditions, mapping.conditions)
    property_path := sprintf("%s.%d.VirtualName", [mapping_path, mapping.index])
    source_mapping_path := scenario_source_path(name, sprintf("%s.%d", [mapping_path, mapping.index]), conditions)
    source_path := sprintf("%s.VirtualName", [source_mapping_path])
    scenario := {
        "value": mapping.value,
        "property_path": property_path,
        "source_path": source_path,
        "conditions": conditions,
    }
}

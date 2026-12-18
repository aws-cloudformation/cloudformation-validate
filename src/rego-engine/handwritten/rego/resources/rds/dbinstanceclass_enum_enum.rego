package resources

import rego.v1

# The RDS instance-class documents are conditional schemas (an allOf of if/then
# blocks): each branch's `if.required` consts (Engine/LicenseModel) select which
# `then.enum` of classes applies, and a class must be in every matching branch's
# enum (the intersection). `region_conditional_invalid` returns the rendered
# message when the class is invalid for the effective scope - the configured
# region, or the union of all regions when none is configured - or is undefined
# when it is valid or no branch matches. Each alternative of an Fn::If around the
# whole Properties is judged with the engine it deploys with and anchored at that
# alternative. Within an alternative only values written directly are judged: a
# class or selector chosen by an Fn::If of its own, referenced or unknown before
# deployment leaves no matching branch.
_rds_instance_class_selector_properties := ["Engine", "LicenseModel"]

# Whether the value at `path` is written directly in the Properties alternative
# the deployment `conditions` select, rather than chosen by an Fn::If of its own:
# its source path then still ends in the property name.
_is_authored_in_alternative(name, path, conditions) if {
    source_parts := split(scenario_source_path(name, path, conditions), ".")
    path_parts := split(path, ".")
    source_parts[count(source_parts) - 1] == path_parts[count(path_parts) - 1]
}

# The directly written scalar selectors of one deployment; a selector that is not
# such a string is absent, so its branch cannot match.
_rds_instance_class_selectors(name, properties, conditions) := {selector: value |
    some selector in _rds_instance_class_selector_properties
    value := object.get(properties, selector, null)
    is_string(value)
    _is_authored_in_alternative(name, sprintf("Properties.%s", [selector]), conditions)
}

_rds_instance_class_scenarios(name, class_property) := {scenario |
    some candidate in properties_scenarios(name, array.concat([class_property], _rds_instance_class_selector_properties))
    class := object.get(candidate.properties, class_property, null)
    is_string(class)
    conditions := _resource_scenario_provable_conditions(name, candidate.conditions)
    _is_authored_in_alternative(name, sprintf("Properties.%s", [class_property]), conditions)
    scenario := {"class": class, "selectors": _rds_instance_class_selectors(name, candidate.properties, conditions), "conditions": conditions}
}

# The Engine is matched case-insensitively for DBInstance.
violation contains make_diag_at_source_conditional("E3025", "ERROR", name,
    "Properties.DBInstanceClass",
    source_path,
    msg,
    "",
    scenario.conditions,
) if {
    cfn_rule_active("E3025")
    some name in resources_of_type("AWS::RDS::DBInstance")
    some scenario in _rds_instance_class_scenarios(name, "DBInstanceClass")
    msg := region_conditional_invalid(data.aws_rds_dbinstance_dbinstanceclass_enum,
        "DBInstanceClass", true, scenario.class, scenario.selectors)
    source_path := scenario_source_path(name, "Properties.DBInstanceClass", scenario.conditions)
}

# Same conditional schema shape for DBCluster, whose Engine is matched
# case-sensitively.
violation contains make_diag_at_source_conditional("E3694", "ERROR", name,
    "Properties.DBClusterInstanceClass",
    source_path,
    msg,
    "",
    scenario.conditions,
) if {
    cfn_rule_active("E3694")
    some name in resources_of_type("AWS::RDS::DBCluster")
    some scenario in _rds_instance_class_scenarios(name, "DBClusterInstanceClass")
    msg := region_conditional_invalid(data.aws_rds_dbcluster_dbclusterinstanceclass_enum,
        "DBClusterInstanceClass", false, scenario.class, scenario.selectors)
    source_path := scenario_source_path(name, "Properties.DBClusterInstanceClass", scenario.conditions)
}

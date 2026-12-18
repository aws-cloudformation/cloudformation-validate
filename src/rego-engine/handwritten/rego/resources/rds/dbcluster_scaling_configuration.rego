package resources

import rego.v1

# ScalingConfiguration configures Aurora Serverless v1, which only the serverless
# engine mode runs, and ServerlessV2ScalingConfiguration configures Serverless v2
# instances, which that mode cannot host.
_engine_mode_rejected_scaling_property := {
    "provisioned": "ScalingConfiguration",
    "serverless": "ServerlessV2ScalingConfiguration",
}

violation contains make_diag_at_source_conditional("E3686", "ERROR", name,
    property_path,
    source_path,
    sprintf("'%s' is not allowed when EngineMode is '%s'", [rejected_property, engine_mode.value]),
    sprintf("Remove %s", [rejected_property]),
    conditions,
) if {
    cfn_rule_active("E3686")
    some name in resources_of_type("AWS::RDS::DBCluster")
    some engine_mode in _literal_string_scenarios(name, "Properties.EngineMode")
    rejected_property := _engine_mode_rejected_scaling_property[engine_mode.value]
    some conditions in _scenarios_with_property(name, engine_mode.conditions, rejected_property)
    property_path := sprintf("Properties.%s", [rejected_property])
    source_path := scenario_source_path(name, property_path, conditions)
}

# An omitted engine mode defaults to provisioned.
violation contains make_diag_at_source_conditional("E3686", "ERROR", name,
    "Properties.ScalingConfiguration",
    source_path,
    "'ScalingConfiguration' is not allowed when EngineMode is omitted; the default engine mode is provisioned",
    "Set EngineMode to serverless or remove ScalingConfiguration",
    conditions,
) if {
    cfn_rule_active("E3686")
    some name in resources_of_type("AWS::RDS::DBCluster")
    some default_mode in property_absence_scenarios(name, "EngineMode")
    some conditions in _scenarios_with_property(name, default_mode, "ScalingConfiguration")
    source_path := scenario_source_path(name, "Properties.ScalingConfiguration", conditions)
}

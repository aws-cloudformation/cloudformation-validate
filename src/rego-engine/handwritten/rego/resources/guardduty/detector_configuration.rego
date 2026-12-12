package resources

import rego.v1

# GuardDuty rejects a detector that configures both the legacy DataSources and the
# Features that replace them, so any provably reachable deployment that sets both
# fails. Each such deployment is reported once, at the authored properties it
# uses, with the condition values that select it.
violation contains make_diag_at_source_conditional("E3063", "ERROR", name, "Properties", source_path,
    "'DataSources' and 'Features' cannot both be specified",
    "Remove 'DataSources' and configure the detector with 'Features'",
    conditions,
) if {
    cfn_rule_active("E3063")
    some name in resources_of_type("AWS::GuardDuty::Detector")
    some scenario in properties_scenarios(name, ["DataSources", "Features"])
    object.get(scenario.properties, "DataSources", null) != null
    object.get(scenario.properties, "Features", null) != null
    conditions := _resource_scenario_provable_conditions(name, scenario.conditions)
    source_path := scenario_source_path(name, "Properties", conditions)
}

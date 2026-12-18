package resources

import rego.v1

# The DB cluster owns these settings for every Aurora instance it contains: RDS
# rejects storage and master password on a cluster member, and the other values
# are documented as having no effect at the instance level.
_aurora_instance_cluster_managed_properties := {
    "AllocatedStorage",
    "CopyTagsToSnapshot",
    "DeletionProtection",
    "EnableIAMDatabaseAuthentication",
    "MasterUserPassword",
}

violation contains make_diag_at_source_conditional("E3682", "ERROR", name,
    property_path,
    source_path,
    sprintf("'%s' is not allowed for Aurora DB instance engine '%s'; the DB cluster manages it", [property_name, engine.value]),
    sprintf("Remove %s from the DB instance and configure it on the DB cluster", [property_name]),
    conditions,
) if {
    cfn_rule_active("E3682")
    some name in resources_of_type("AWS::RDS::DBInstance")
    some engine in _literal_string_scenarios(name, "Properties.Engine")
    startswith(engine.value, "aurora")
    some property_name in _aurora_instance_cluster_managed_properties
    some presence in _property_presence_scenarios(name, property_name)
    conditions := _scenario_conditions_provably_merged(name, engine.conditions, presence)
    property_path := sprintf("Properties.%s", [property_name])
    source_path := scenario_source_path(name, property_path, conditions)
}

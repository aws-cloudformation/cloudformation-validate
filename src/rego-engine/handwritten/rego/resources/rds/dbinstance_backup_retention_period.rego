package resources

import rego.v1

_db_instance_backup_retention_maximum_days := 35

# The deployments in which a DB instance has neither a cluster nor a source
# instance managing its backups. A member or replica takes its retention from that
# source and ignores its own value, so only a standalone instance is held to the
# maximum.
_db_instance_standalone_scenarios(name, conditions) := {standalone |
    some cluster_absence in property_absence_scenarios(name, "DBClusterIdentifier")
    some source_absence in property_absence_scenarios(name, "SourceDBInstanceIdentifier")
    without_cluster := _scenario_conditions_provably_merged(name, conditions, cluster_absence)
    standalone := _scenario_conditions_provably_merged(name, without_cluster, source_absence)
}

# RDS keeps automated backups of a standalone non-Aurora DB instance for at most
# 35 days and rejects a longer retention period.
violation contains make_diag_at_source_conditional("E3719", "ERROR", name,
    "Properties.BackupRetentionPeriod",
    source_path,
    sprintf("%d exceeds maximum %d for a non-Aurora engine", [retention_days, _db_instance_backup_retention_maximum_days]),
    "Set BackupRetentionPeriod to at most 35 days",
    conditions,
) if {
    cfn_rule_active("E3719")
    some name in resources_of_type("AWS::RDS::DBInstance")
    some engine in _literal_string_scenarios(name, "Properties.Engine")
    not startswith(engine.value, "aurora")
    some retention in _literal_value_scenarios(name, "Properties.BackupRetentionPeriod")
    retention_days := coerce_to_integer(retention.value)
    retention_days > _db_instance_backup_retention_maximum_days
    engine_and_retention := _scenario_conditions_provably_merged(name, engine.conditions, retention.conditions)
    some conditions in _db_instance_standalone_scenarios(name, engine_and_retention)
    source_path := scenario_source_path(name, "Properties.BackupRetentionPeriod", conditions)
}

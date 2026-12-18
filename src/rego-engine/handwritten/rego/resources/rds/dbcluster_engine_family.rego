package resources

import rego.v1

_aurora_cluster_engines := {"aurora-mysql", "aurora-postgresql"}

_multi_az_cluster_engines := {"mysql", "postgres"}

# Aurora clusters grow their cluster volume on demand, so the per-instance
# storage, class and network settings of a Multi-AZ DB cluster do not apply.
_aurora_cluster_multi_az_only_properties := {"AllocatedStorage", "DBClusterInstanceClass", "Iops", "PubliclyAccessible"}

_aurora_cluster_storage_types := ["aurora", "aurora-iopt1"]

_multi_az_cluster_aurora_only_properties := {
    "AvailabilityZones",
    "BacktrackWindow",
    "Domain",
    "DomainIAMRoleName",
    "EnableGlobalWriteForwarding",
    "EnableHttpEndpoint",
    "EnableIAMDatabaseAuthentication",
    "EngineMode",
    "GlobalClusterIdentifier",
    "NetworkType",
    "ScalingConfiguration",
    "ServerlessV2ScalingConfiguration",
    "SourceRegion",
}

_multi_az_cluster_storage_types := ["io1", "io2", "gp3"]

# Multi-AZ DB clusters default to io1 storage when StorageType is omitted, and
# every provisioned-IOPS storage type needs an explicit Iops.
_multi_az_cluster_provisioned_iops_storage_types := {"io1", "io2"}

_quoted_list(values) := sprintf("[%s]", [concat(", ", [sprintf("'%s'", [value]) | some value in values])])

_aurora_cluster_engine_scenarios(name) := {engine |
    some engine in _literal_string_scenarios(name, "Properties.Engine")
    engine.value in _aurora_cluster_engines
}

_multi_az_cluster_engine_scenarios(name) := {engine |
    some engine in _literal_string_scenarios(name, "Properties.Engine")
    engine.value in _multi_az_cluster_engines
}

# The deployments identified by `conditions` in which the top-level property is
# also authored, each as the joined assignment.
_scenarios_with_property(name, conditions, property_name) := {joined |
    some presence in _property_presence_scenarios(name, property_name)
    joined := _scenario_conditions_provably_merged(name, conditions, presence)
}

# The deployments identified by `conditions` in which the top-level property is
# absent, each as the joined assignment.
_scenarios_without_property(name, conditions, property_name) := {joined |
    some absence in property_absence_scenarios(name, property_name)
    joined := _scenario_conditions_provably_merged(name, conditions, absence)
}

# An Aurora DB cluster manages its storage volume and its instances carry their
# own class and network settings, so the storage, class and accessibility
# properties of a Multi-AZ DB cluster are rejected.
violation contains make_diag_at_source_conditional("E3693", "ERROR", name,
    property_path,
    source_path,
    sprintf("'%s' is not allowed for Aurora DB cluster engine '%s'", [property_name, engine.value]),
    sprintf("Remove %s", [property_name]),
    conditions,
) if {
    cfn_rule_active("E3693")
    some name in resources_of_type("AWS::RDS::DBCluster")
    some engine in _aurora_cluster_engine_scenarios(name)
    some property_name in _aurora_cluster_multi_az_only_properties
    some conditions in _scenarios_with_property(name, engine.conditions, property_name)
    property_path := sprintf("Properties.%s", [property_name])
    source_path := scenario_source_path(name, property_path, conditions)
}

violation contains make_diag_at_source_conditional("E3693", "ERROR", name,
    "Properties.StorageType",
    source_path,
    sprintf("'%s' is not one of %s for Aurora DB cluster engine '%s'", [storage_type.value, _quoted_list(_aurora_cluster_storage_types), engine.value]),
    "Set StorageType to aurora or aurora-iopt1",
    conditions,
) if {
    cfn_rule_active("E3693")
    some name in resources_of_type("AWS::RDS::DBCluster")
    some engine in _aurora_cluster_engine_scenarios(name)
    some storage_type in _literal_string_scenarios(name, "Properties.StorageType")
    not storage_type.value in _aurora_cluster_storage_types
    conditions := _scenario_conditions_provably_merged(name, engine.conditions, storage_type.conditions)
    source_path := scenario_source_path(name, "Properties.StorageType", conditions)
}

# A Multi-AZ DB cluster provisions a class of instances with their own storage,
# so it requires the class, storage and provisioned IOPS that Aurora clusters
# manage themselves and rejects the Aurora-only settings. A read replica takes
# its storage from the replication source.
violation contains make_diag_at_source_conditional("E3692", "ERROR", name,
    property_path,
    source_path,
    sprintf("'%s' is not allowed for Multi-AZ DB cluster engine '%s'", [property_name, engine.value]),
    sprintf("Remove %s", [property_name]),
    conditions,
) if {
    cfn_rule_active("E3692")
    some name in resources_of_type("AWS::RDS::DBCluster")
    some engine in _multi_az_cluster_engine_scenarios(name)
    some property_name in _multi_az_cluster_aurora_only_properties
    some conditions in _scenarios_with_property(name, engine.conditions, property_name)
    property_path := sprintf("Properties.%s", [property_name])
    source_path := scenario_source_path(name, property_path, conditions)
}

violation contains make_diag_at_source_conditional("E3692", "ERROR", name,
    "Properties.StorageType",
    source_path,
    sprintf("'%s' is not one of %s for Multi-AZ DB cluster engine '%s'", [storage_type.value, _quoted_list(_multi_az_cluster_storage_types), engine.value]),
    "Set StorageType to io1, io2 or gp3",
    conditions,
) if {
    cfn_rule_active("E3692")
    some name in resources_of_type("AWS::RDS::DBCluster")
    some engine in _multi_az_cluster_engine_scenarios(name)
    some storage_type in _literal_string_scenarios(name, "Properties.StorageType")
    not storage_type.value in _multi_az_cluster_storage_types
    conditions := _scenario_conditions_provably_merged(name, engine.conditions, storage_type.conditions)
    source_path := scenario_source_path(name, "Properties.StorageType", conditions)
}

violation contains make_diag_at_source_conditional("E3692", "ERROR", name,
    "Properties",
    source_path,
    sprintf("'DBClusterInstanceClass' is a required property for Multi-AZ DB cluster engine '%s'", [engine.value]),
    "Add DBClusterInstanceClass",
    conditions,
) if {
    cfn_rule_active("E3692")
    some name in resources_of_type("AWS::RDS::DBCluster")
    some engine in _multi_az_cluster_engine_scenarios(name)
    some conditions in _scenarios_without_property(name, engine.conditions, "DBClusterInstanceClass")
    source_path := scenario_source_path(name, "Properties", conditions)
}

violation contains make_diag_at_source_conditional("E3692", "ERROR", name,
    "Properties.AllocatedStorage",
    source_path,
    "'AllocatedStorage' is not allowed on a Multi-AZ DB cluster read replica (ReplicationSourceIdentifier is set)",
    "Remove AllocatedStorage; the replica takes its storage from the replication source",
    conditions,
) if {
    cfn_rule_active("E3692")
    some name in resources_of_type("AWS::RDS::DBCluster")
    some engine in _multi_az_cluster_engine_scenarios(name)
    some replica in _scenarios_with_property(name, engine.conditions, "ReplicationSourceIdentifier")
    some conditions in _scenarios_with_property(name, replica, "AllocatedStorage")
    source_path := scenario_source_path(name, "Properties.AllocatedStorage", conditions)
}

violation contains make_diag_at_source_conditional("E3692", "ERROR", name,
    "Properties",
    source_path,
    sprintf("'AllocatedStorage' is a required property for Multi-AZ DB cluster engine '%s'", [engine.value]),
    "Add AllocatedStorage",
    conditions,
) if {
    cfn_rule_active("E3692")
    some name in resources_of_type("AWS::RDS::DBCluster")
    some engine in _multi_az_cluster_engine_scenarios(name)
    some standalone in _scenarios_without_property(name, engine.conditions, "ReplicationSourceIdentifier")
    some conditions in _scenarios_without_property(name, standalone, "AllocatedStorage")
    source_path := scenario_source_path(name, "Properties", conditions)
}

violation contains make_diag_at_source_conditional("E3692", "ERROR", name,
    "Properties",
    source_path,
    sprintf("'Iops' is a required property when StorageType is '%s'", [storage_type.value]),
    "Add Iops",
    conditions,
) if {
    cfn_rule_active("E3692")
    some name in resources_of_type("AWS::RDS::DBCluster")
    some engine in _multi_az_cluster_engine_scenarios(name)
    some storage_type in _literal_string_scenarios(name, "Properties.StorageType")
    storage_type.value in _multi_az_cluster_provisioned_iops_storage_types
    provisioned := _scenario_conditions_provably_merged(name, engine.conditions, storage_type.conditions)
    some conditions in _scenarios_without_property(name, provisioned, "Iops")
    source_path := scenario_source_path(name, "Properties", conditions)
}

violation contains make_diag_at_source_conditional("E3692", "ERROR", name,
    "Properties",
    source_path,
    "'Iops' is a required property when StorageType is omitted; Multi-AZ DB clusters default to io1 storage",
    "Add Iops or set StorageType to gp3",
    conditions,
) if {
    cfn_rule_active("E3692")
    some name in resources_of_type("AWS::RDS::DBCluster")
    some engine in _multi_az_cluster_engine_scenarios(name)
    some default_storage in _scenarios_without_property(name, engine.conditions, "StorageType")
    some conditions in _scenarios_without_property(name, default_storage, "Iops")
    source_path := scenario_source_path(name, "Properties", conditions)
}

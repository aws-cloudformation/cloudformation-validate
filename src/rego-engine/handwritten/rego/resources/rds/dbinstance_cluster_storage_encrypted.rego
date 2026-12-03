package resources

import rego.v1

# A DB cluster created from one of these sources takes its storage encryption from
# the source, so its own StorageEncrypted value does not settle whether it is
# encrypted.
_db_cluster_encryption_source_properties := {
    "GlobalClusterIdentifier",
    "ReplicationSourceIdentifier",
    "SnapshotIdentifier",
    "SourceDBClusterIdentifier",
    "SourceDbClusterResourceId",
}

_db_cluster_inherits_encryption(cluster_name) if {
    some property in _db_cluster_encryption_source_properties
    has_property(cluster_name, property)
}

# Whether a DB cluster's storage is encrypted in each deployment whose template
# settles it. An omitted StorageEncrypted leaves a cluster that inherits nothing
# unencrypted.
_db_cluster_storage_encrypted_scenarios(cluster_name) := {{"value": false, "conditions": conditions}} if {
    not _db_cluster_inherits_encryption(cluster_name)
    not has_property(cluster_name, "Properties.StorageEncrypted")
    conditions := _resource_creation_conditions(cluster_name)
}

_db_cluster_storage_encrypted_scenarios(cluster_name) := scenarios if {
    not _db_cluster_inherits_encryption(cluster_name)
    has_property(cluster_name, "Properties.StorageEncrypted")
    scenarios := {scenario |
        some authored in _literal_value_scenarios(cluster_name, "Properties.StorageEncrypted")
        scenario := {"value": coerce_to_bool(authored.value), "conditions": authored.conditions}
    }
}

_db_cluster_encryption_description(encrypted) := "is encrypted" if {
    encrypted == true
}

_db_cluster_encryption_description(encrypted) := "is not encrypted" if {
    encrypted == false
}

# The DB cluster manages storage encryption for its instances, and RDS rejects an
# instance whose StorageEncrypted disagrees with the cluster it joins in any
# reachable deployment.
violation contains make_diag_at_source_conditional("E3709", "ERROR", name,
    "Properties.StorageEncrypted",
    source_path,
    sprintf("StorageEncrypted %v does not match DBCluster '%s', which %s", [
        instance_encrypted,
        cluster_name,
        _db_cluster_encryption_description(cluster.value),
    ]),
    "Remove StorageEncrypted from the DB instance or set it to match its DB cluster",
    conditions,
) if {
    cfn_rule_active("E3709")
    some name in resources_of_type("AWS::RDS::DBInstance")
    some cluster_reference in _referenced_resource_scenarios(name, "Properties.DBClusterIdentifier", "AWS::RDS::DBCluster")
    cluster_name := cluster_reference.value
    some instance in _literal_value_scenarios(name, "Properties.StorageEncrypted")
    instance_encrypted := coerce_to_bool(instance.value)
    some cluster in _db_cluster_storage_encrypted_scenarios(cluster_name)
    instance_encrypted != cluster.value
    encryption_conditions := _scenario_conditions_provably_merged(name, instance.conditions, cluster.conditions)
    conditions := _scenario_conditions_provably_merged(name, encryption_conditions, cluster_reference.conditions)
    source_path := scenario_source_path(name, "Properties.StorageEncrypted", conditions)
}

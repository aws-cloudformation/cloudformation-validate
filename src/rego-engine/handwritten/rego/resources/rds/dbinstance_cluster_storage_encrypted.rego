package resources

import rego.v1

# A DB cluster created from a global database, a replication source, a snapshot, or
# a source cluster takes its storage encryption from that source, so its own
# StorageEncrypted value does not settle whether it is encrypted.
#
# The deployments in which none of those sources is present, so the cluster's own
# StorageEncrypted settles whether it is encrypted. A source authored in only some
# deployments leaves the others to the cluster itself; a source authored in every
# deployment leaves none.
_db_cluster_own_encryption_scenarios(cluster_name) := {conditions |
    some global_absence in property_absence_scenarios(cluster_name, "GlobalClusterIdentifier")
    some replication_absence in property_absence_scenarios(cluster_name, "ReplicationSourceIdentifier")
    some snapshot_absence in property_absence_scenarios(cluster_name, "SnapshotIdentifier")
    some source_cluster_absence in property_absence_scenarios(cluster_name, "SourceDBClusterIdentifier")
    some source_resource_absence in property_absence_scenarios(cluster_name, "SourceDbClusterResourceId")
    without_global_or_replication := _scenario_conditions_provably_merged(cluster_name, global_absence, replication_absence)
    without_snapshot := _scenario_conditions_provably_merged(cluster_name, without_global_or_replication, snapshot_absence)
    without_source_cluster := _scenario_conditions_provably_merged(cluster_name, without_snapshot, source_cluster_absence)
    conditions := _scenario_conditions_provably_merged(cluster_name, without_source_cluster, source_resource_absence)
}

# The StorageEncrypted value a DB cluster declares in each deployment whose
# template settles it; an omitted StorageEncrypted declares the unencrypted default
# in every deployment that creates the cluster.
_db_cluster_declared_storage_encrypted_scenarios(cluster_name) := {{"value": false, "conditions": conditions}} if {
    not has_property(cluster_name, "Properties.StorageEncrypted")
    conditions := _resource_creation_conditions(cluster_name)
}

_db_cluster_declared_storage_encrypted_scenarios(cluster_name) := scenarios if {
    has_property(cluster_name, "Properties.StorageEncrypted")
    scenarios := {scenario |
        some authored in _literal_value_scenarios(cluster_name, "Properties.StorageEncrypted")
        scenario := {"value": coerce_to_bool(authored.value), "conditions": authored.conditions}
    }
}

# Whether a DB cluster's storage is encrypted in each deployment whose template
# settles it: the deployments in which the cluster inherits nothing from a source,
# joined with the value it declares there.
_db_cluster_storage_encrypted_scenarios(cluster_name) := {scenario |
    some own_encryption_conditions in _db_cluster_own_encryption_scenarios(cluster_name)
    some declared in _db_cluster_declared_storage_encrypted_scenarios(cluster_name)
    conditions := _scenario_conditions_provably_merged(cluster_name, own_encryption_conditions, declared.conditions)
    scenario := {"value": declared.value, "conditions": conditions}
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

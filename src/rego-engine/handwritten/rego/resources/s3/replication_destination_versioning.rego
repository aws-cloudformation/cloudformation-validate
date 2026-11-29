package resources

import rego.v1

# S3 replicates only into a bucket with versioning enabled. When the destination
# is a bucket in the same template, its authored VersioningConfiguration shows
# whether that holds: an absent configuration or a literal status other than
# Enabled is rejected. A bucket whose Properties are built by an intrinsic is
# skipped because its configuration is only known at deployment.
_s3_bucket_versioning_not_enabled(bucket) := "has no VersioningConfiguration" if {
    properties := input.resources[bucket].properties
    is_object(properties)
    not _s3_properties_are_intrinsic(properties)
    not "VersioningConfiguration" in object.keys(properties)
}

_s3_bucket_versioning_not_enabled(bucket) := sprintf("has versioning status %s", [status]) if {
    status := input.resources[bucket].properties.VersioningConfiguration.Status
    is_string(status)
    status != "Enabled"
}

_s3_replication_destination(name, bucket_path) := follow_ref(name, bucket_path)

# The template resource whose ARN a Fn::Sub or Fn::Join destination builds, such
# as arn:${AWS::Partition}:s3:::${Bucket}. The value must reference exactly one
# resource and contain no condition or selection, so the destination does not
# change at deployment.
_s3_replication_destination(name, bucket_path) := destination if {
    not follow_ref(name, bucket_path)
    edges := [edge |
        some edge in edges_from(name)
        _s3_path_within(edge.sourcePath, bucket_path)
    ]
    not _s3_destination_is_dynamic(edges)
    targets := {edge.target | some edge in edges; input.resources[edge.target]}
    count(targets) == 1
    some destination in targets
}

_s3_path_within(path, bucket_path) if path == bucket_path

_s3_path_within(path, bucket_path) if startswith(path, concat("", [bucket_path, "."]))

_s3_destination_is_dynamic(edges) if {
    some edge in edges
    some function in ["Fn::If", "Fn::Select", "Fn::FindInMap", "Fn::ImportValue"]
    contains(edge.sourcePath, function)
}

_s3_properties_are_intrinsic(properties) if {
    some key in object.keys(properties)
    startswith(key, "Fn::")
}

violation contains make_diag_full("E9020", "ERROR", name,
    bucket_path,
    sprintf("Replication destination bucket '%s' %s; S3 replicates only into a bucket with versioning enabled", [destination, reason]),
    sprintf("Set VersioningConfiguration.Status to Enabled on '%s'", [destination]),
    "") if {
    cfn_rule_active("E9020")
    some name in resources_of_type("AWS::S3::Bucket")
    rules := input.resources[name].properties.ReplicationConfiguration.Rules
    is_array(rules)
    some rule_idx, rule in rules
    is_object(rule)
    bucket_path := sprintf("Properties.ReplicationConfiguration.Rules.%d.Destination.Bucket", [rule_idx])
    destination := _s3_replication_destination(name, bucket_path)
    destination in resources_of_type("AWS::S3::Bucket")
    reason := _s3_bucket_versioning_not_enabled(destination)
}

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

_s3_replication_destination(name, bucket_path, _bucket) := follow_ref(name, bucket_path)

# The placeholder name when value is exactly one <prefix>name} placeholder; an
# escaped ${!name} is literal text, not a placeholder.
_s3_replication_placeholder_name(value, prefix) := name if {
    startswith(value, prefix)
    endswith(value, "}")
    name := trim_suffix(trim_prefix(value, prefix), "}")
    regex.match(`^[^{}!][^{}]*$`, name)
}

# The bucket-name component of arn:<partition>:s3:::<bucket name>, where the
# partition is exactly one non-empty, colon-free segment.
_s3_arn_bucket_component(rendered) := parts[1] if {
    startswith(rendered, "arn:")
    parts := split(trim_prefix(rendered, "arn:"), ":s3:::")
    count(parts) == 2
    regex.match(`^[^:]+$`, parts[0])
}

# The single resource placeholder a partially rendered Fn::Sub or Fn::Join
# destination keeps: the whole ARN, or the bucket name inside an S3 ARN.
_s3_replication_placeholder(reason) := placeholder if {
    rendered := trim_prefix(reason, "Sub:")
    rendered != reason
    placeholder := _s3_rendered_placeholder("sub", rendered, "${")
}

_s3_replication_placeholder(reason) := placeholder if {
    rendered := trim_prefix(reason, "Join:")
    rendered != reason
    placeholder := _s3_rendered_placeholder("join", rendered, "{ref:")
}

_s3_rendered_placeholder(intrinsic, rendered, prefix) := placeholder if {
    name := _s3_replication_placeholder_name(rendered, prefix)
    placeholder := {"intrinsic": intrinsic, "reference": "arn", "name": name}
}

_s3_rendered_placeholder(intrinsic, rendered, prefix) := placeholder if {
    name := _s3_replication_placeholder_name(_s3_arn_bucket_component(rendered), prefix)
    placeholder := {"intrinsic": intrinsic, "reference": "bucket_name", "name": name}
}

_s3_replication_edge_is_direct(edge, bucket_path, placeholder) if {
    placeholder.intrinsic == "sub"
    edge.sourcePath == bucket_path
}

_s3_replication_edge_is_direct(edge, bucket_path, placeholder) if {
    placeholder.intrinsic == "join"
    item_prefix := sprintf("%s.Fn::Join.1.", [bucket_path])
    startswith(edge.sourcePath, item_prefix)
    item_index := trim_prefix(edge.sourcePath, item_prefix)
    regex.match(`^[0-9]+$`, item_index)
}

# The resolver renders a Sub placeholder as ${Bucket.Arn} or ${Bucket} and a
# Join item as {ref:Bucket} for both kinds.
_s3_replication_placeholder_names_edge(placeholder, edge) if {
    placeholder.reference == "arn"
    edge.kind == "GetAtt"
    edge.attr == "Arn"
    placeholder.name == _s3_replication_arn_placeholder_name(placeholder.intrinsic, edge.target)
}

_s3_replication_placeholder_names_edge(placeholder, edge) if {
    placeholder.reference == "bucket_name"
    edge.kind == "Ref"
    placeholder.name == edge.target
}

_s3_replication_arn_placeholder_name("sub", target) := sprintf("%s.Arn", [target])

_s3_replication_arn_placeholder_name("join", target) := target

# A variable map resolves its values at the Sub's own path and can bind the
# placeholder to a value merely derived from the bucket whose name it shadows,
# so only the string form proves that an edge there belongs to its placeholder.
# shortcut: a map whose key maps to its own bucket is skipped as well; expand
# when authored map entries can be compared structurally.
_s3_replication_edges_belong_to_placeholders(name, bucket_path, placeholder) if {
    placeholder.intrinsic == "sub"
    authored_sub_has_variable_map(name, bucket_path) == false
}

_s3_replication_edges_belong_to_placeholders(_name, _bucket_path, placeholder) if placeholder.intrinsic == "join"

_s3_replication_destination(name, bucket_path, bucket) := edge.target if {
    not follow_ref(name, bucket_path)
    placeholder := _s3_replication_placeholder(bucket.__dynamic)
    _s3_replication_edges_belong_to_placeholders(name, bucket_path, placeholder)
    some edge in input.resources[name].outgoingRefs
    input.resources[edge.target]
    object.get(edge, "conditionContext", null) == null
    _s3_replication_edge_is_direct(edge, bucket_path, placeholder)
    _s3_replication_placeholder_names_edge(placeholder, edge)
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
    destination := _s3_replication_destination(name, bucket_path, rule.Destination.Bucket)
    destination in resources_of_type("AWS::S3::Bucket")
    reason := _s3_bucket_versioning_not_enabled(destination)
}

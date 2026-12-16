package resources

import rego.v1

# The destination property of each notification configuration list, with the
# resource type a destination in the same template has.
_s3_notification_destination_kinds := {
    "QueueConfigurations": {"property": "Queue", "type": "AWS::SQS::Queue"},
    "TopicConfigurations": {"property": "Topic", "type": "AWS::SNS::Topic"},
    "LambdaConfigurations": {"property": "Function", "type": "AWS::Lambda::Function"},
}

_s3_notification_destination_paths(name) := {destination |
    notification := input.resources[name].properties.NotificationConfiguration
    is_object(notification)
    some list_name, kind in _s3_notification_destination_kinds
    configurations := notification[list_name]
    is_array(configurations)
    some index, configuration in configurations
    is_object(configuration)
    destination := {
        "list": list_name,
        "index": index,
        "kind": kind,
        "path": sprintf("Properties.NotificationConfiguration.%s.%d.%s", [list_name, index, kind.property]),
    }
}

# S3 delivers notifications only to a queue, topic or function in the bucket's
# region. The deployment region is known only when the caller sets it.
_s3_arn_region(arn) := parts[3] if {
    startswith(arn, "arn:")
    parts := split(arn, ":")
    count(parts) > 3
    parts[3] != ""
}

violation contains make_diag_at_source_conditional("E9030", "ERROR", name,
    destination.path,
    source_path,
    sprintf("%s %d %s '%s' is in region %s but the stack deploys to %s; S3 sends notifications only to destinations in the bucket's region", [destination.list, destination.index, destination.kind.property, scenario.value, arn_region, region]),
    sprintf("Use a %s in %s", [destination.kind.property, region]),
    conditions,
) if {
    cfn_rule_active("E9030")
    region := input_region()
    is_string(region)
    some name in resources_of_type("AWS::S3::Bucket")
    some destination in _s3_notification_destination_paths(name)
    some scenario in resolve_scenarios(name, destination.path)
    not scenario_uses_unresolved_parameter(name, destination.path, scenario.conditions)
    is_string(scenario.value)
    arn_region := _s3_arn_region(scenario.value)
    arn_region != region
    conditions := _scenario_conditions_provably_merged(name, scenario.conditions, {})
    source_path := scenario_source_path(name, destination.path, conditions)
}

# S3 sends a test message to each destination when the configuration is put and
# rejects it when the destination's resource policy does not let S3 send. Only
# the decidable case is judged: the destination is a resource of this template
# and no resource of the template could attach a policy to it. What a policy
# allows is not judged, and neither is the order of creation.
_s3_notification_destination_policies := {
    "AWS::SQS::Queue": [
        {"type": "AWS::SQS::QueuePolicy", "property": "Queues", "is_list": true},
        {"type": "AWS::SQS::QueueInlinePolicy", "property": "Queue", "is_list": false},
    ],
    "AWS::SNS::Topic": [
        {"type": "AWS::SNS::TopicPolicy", "property": "Topics", "is_list": true},
        {"type": "AWS::SNS::TopicInlinePolicy", "property": "TopicArn", "is_list": false},
    ],
    "AWS::Lambda::Function": [{"type": "AWS::Lambda::Permission", "property": "FunctionName", "is_list": false}],
}

# Resources that run code or another template during deployment and could
# attach a policy that the template does not show.
_s3_template_has_opaque_resource if {
    some resource in input.resources
    resource_type := object.get(resource, "resourceType", "")
    _s3_opaque_resource_type(resource_type)
}

_s3_opaque_resource_type(resource_type) if startswith(resource_type, "Custom::")

_s3_opaque_resource_type(resource_type) if startswith(resource_type, "AWS::Serverless::")

_s3_opaque_resource_type(resource_type) if resource_type in {
    "AWS::CloudFormation::CustomResource",
    "AWS::CloudFormation::Stack",
}

# A policy target that provably names another resource of the destination type.
_s3_policy_targets_other(policy, path, destination, destination_type) if {
    target := follow_ref(policy, path)
    target != destination
    target in resources_of_type(destination_type)
}

_s3_policy_may_target(policy, rule, destination, destination_type) if {
    rule.is_list
    not is_array(input.resources[policy].properties[rule.property])
}

_s3_policy_may_target(policy, rule, destination, destination_type) if {
    rule.is_list
    targets := input.resources[policy].properties[rule.property]
    is_array(targets)
    some index, _ in targets
    not _s3_policy_targets_other(policy, sprintf("Properties.%s.%d", [rule.property, index]), destination, destination_type)
}

_s3_policy_may_target(policy, rule, destination, destination_type) if {
    not rule.is_list
    not _s3_policy_targets_other(policy, sprintf("Properties.%s", [rule.property]), destination, destination_type)
}

_s3_notification_destination_has_policy(destination, destination_type) if {
    some rule in _s3_notification_destination_policies[destination_type]
    some policy in resources_of_type(rule.type)
    _s3_policy_may_target(policy, rule, destination, destination_type)
}

violation contains make_diag_full("E9031", "ERROR", name,
    destination.path,
    sprintf("%s '%s' has no resource policy in this template, so S3 cannot validate the notification destination", [destination.kind.type, target]),
    sprintf("Add a resource policy that lets s3.amazonaws.com send to '%s'", [target]),
    "") if {
    cfn_rule_active("E9031")
    not _s3_template_has_opaque_resource
    some name in resources_of_type("AWS::S3::Bucket")
    some destination in _s3_notification_destination_paths(name)
    target := follow_ref(name, destination.path)
    target in resources_of_type(destination.kind.type)
    not _s3_notification_destination_has_policy(target, destination.kind.type)
}

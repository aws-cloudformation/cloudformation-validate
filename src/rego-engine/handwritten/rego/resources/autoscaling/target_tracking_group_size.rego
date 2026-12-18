package resources

import rego.v1

# The deployments in which a scaling policy uses target tracking.
_target_tracking_policy_scenarios(name) := {policy_type.conditions |
    some policy_type in _literal_string_scenarios(name, "Properties.PolicyType")
    policy_type.value == "TargetTrackingScaling"
}

_auto_scaling_group_size_scenarios(group_name, path) := {scenario |
    some authored in _literal_value_scenarios(group_name, path)
    scenario := {"value": coerce_to_integer(authored.value), "conditions": authored.conditions}
}

# A target tracking policy can only scale a group whose maximum size is greater
# than its minimum size, so every reachable deployment that pairs such a policy
# with a group that cannot grow is reported.
violation contains make_diag_at_source_conditional("E3712", "ERROR", group_name,
    "Properties.MaxSize",
    source_path,
    sprintf("MaxSize %d must be greater than MinSize %d for a TargetTrackingScaling policy to scale the group", [max_size.value, min_size.value]),
    "Set MaxSize greater than MinSize so the target tracking policy can scale the group",
    conditions,
) if {
    cfn_rule_active("E3712")
    some name in resources_of_type("AWS::AutoScaling::ScalingPolicy")
    some policy_conditions in _target_tracking_policy_scenarios(name)
    some group in _referenced_resource_scenarios(name, "Properties.AutoScalingGroupName", "AWS::AutoScaling::AutoScalingGroup")
    group_name := group.value
    some min_size in _auto_scaling_group_size_scenarios(group_name, "Properties.MinSize")
    some max_size in _auto_scaling_group_size_scenarios(group_name, "Properties.MaxSize")
    max_size.value <= min_size.value
    size_conditions := _scenario_conditions_provably_merged(group_name, min_size.conditions, max_size.conditions)
    policy_and_group_conditions := _scenario_conditions_provably_merged(group_name, policy_conditions, group.conditions)
    conditions := _scenario_conditions_provably_merged(group_name, size_conditions, policy_and_group_conditions)
    source_path := scenario_source_path(group_name, "Properties.MaxSize", conditions)
}

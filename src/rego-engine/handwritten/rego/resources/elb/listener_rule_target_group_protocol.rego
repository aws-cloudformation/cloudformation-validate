package resources

import rego.v1

# Every place a listener rule names a target group: an action's TargetGroupArn and
# each target group of a weighted ForwardConfig.
_listener_rule_target_group_paths(name) := action_paths | forward_paths if {
    actions := input.resources[name].properties.Actions
    is_array(actions)
    action_paths := {sprintf("Properties.Actions.%d.TargetGroupArn", [action_index]) |
        some action_index, _ in actions
    }
    forward_paths := {path |
        some action_index, action in actions
        target_groups := action.ForwardConfig.TargetGroups
        is_array(target_groups)
        some target_group_index, _ in target_groups
        path := sprintf("Properties.Actions.%d.ForwardConfig.TargetGroups.%d.TargetGroupArn", [
            action_index,
            target_group_index,
        ])
    }
}

# Only Gateway Load Balancers support GENEVE target groups, and they have no
# listener rules, so a listener rule cannot forward to one. A target group is
# reported once per deployment in which a rule forwards to it as GENEVE.
violation contains make_diag_at_source_conditional("E3711", "ERROR", target_group,
    "Properties.Protocol",
    source_path,
    "Listener rules cannot forward to this target group because only Gateway Load Balancers support the GENEVE protocol",
    "Forward the listener rule to a target group whose protocol its load balancer supports",
    conditions,
) if {
    cfn_rule_active("E3711")
    some name in resources_of_type("AWS::ElasticLoadBalancingV2::ListenerRule")
    some target_group_path in _listener_rule_target_group_paths(name)
    some target_group_reference in _referenced_resource_scenarios(name, target_group_path, "AWS::ElasticLoadBalancingV2::TargetGroup")
    target_group := target_group_reference.value
    some protocol in _literal_string_scenarios(target_group, "Properties.Protocol")
    protocol.value == "GENEVE"
    conditions := _scenario_conditions_provably_merged(name, target_group_reference.conditions, protocol.conditions)
    source_path := scenario_source_path(target_group, "Properties.Protocol", conditions)
}

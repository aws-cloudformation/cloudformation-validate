package resources

import rego.v1

# Every place a listener rule names a target group, with the deployments that
# author it: an action's TargetGroupArn and each target group of a weighted
# ForwardConfig, whose own list conditions are merged into the action's.
_listener_rule_target_group_paths(name) := action_paths | forward_paths if {
    actions := _list_item_scenarios(name, "Properties.Actions")
    action_paths := {{"path": sprintf("%s.TargetGroupArn", [action.path]), "conditions": action.conditions} |
        some action in actions
    }
    forward_paths := {{"path": sprintf("%s.TargetGroupArn", [target_group.path]), "conditions": conditions} |
        some action in actions
        some target_group in _list_item_scenarios(name, sprintf("%s.ForwardConfig.TargetGroups", [action.path]))
        conditions := _scenario_conditions_provably_merged(name, action.conditions, target_group.conditions)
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
    some target_group_reference in _referenced_resource_scenarios(name, target_group_path.path, "AWS::ElasticLoadBalancingV2::TargetGroup")
    forwarding_conditions := _scenario_conditions_provably_merged(name, target_group_path.conditions, target_group_reference.conditions)
    target_group := target_group_reference.value
    some protocol in _literal_string_scenarios(target_group, "Properties.Protocol")
    protocol.value == "GENEVE"
    conditions := _scenario_conditions_provably_merged(name, forwarding_conditions, protocol.conditions)
    source_path := scenario_source_path(target_group, "Properties.Protocol", conditions)
}

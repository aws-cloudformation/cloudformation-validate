package resources

import rego.v1

_s3_overlaps_replication_rules_path := "Properties.ReplicationConfiguration.Rules"

_s3_overlaps_notification_lists := [
    "QueueConfigurations",
    "TopicConfigurations",
    "LambdaConfigurations",
]

_s3_overlaps_prefixes_overlap(left, right) if startswith(left, right)

_s3_overlaps_prefixes_overlap(left, right) if startswith(right, left)

_s3_overlaps_suffixes_overlap(left, right) if endswith(left, right)

_s3_overlaps_suffixes_overlap(left, right) if endswith(right, left)

# A replication rule without Filter and Priority follows the first schema
# version, which selects objects by Prefix alone and has nothing to order two
# matching rules, so S3 rejects two such rules whose prefixes overlap. Rules of
# the current schema version may overlap because Priority orders them.
_s3_overlaps_v1_replication_rules contains replication_rule if {
    some name in resources_of_type("AWS::S3::Bucket")
    some rule_member in list_member_scenarios(name, _s3_overlaps_replication_rules_path)
    object.get(rule_member.value, "Filter", null) == null
    object.get(rule_member.value, "Priority", null) == null
    prefix_path := sprintf("%s.%d.Prefix", [_s3_overlaps_replication_rules_path, rule_member.index])
    some prefix_scenario in resolve_scenarios(name, prefix_path)
    _scenario_conditions_compatible(name, rule_member.conditions, prefix_scenario.conditions)
    conditions := object.union(rule_member.conditions, prefix_scenario.conditions)
    not scenario_uses_unresolved_parameter(name, prefix_path, conditions)
    is_string(prefix_scenario.value)
    replication_rule := {
        "name": name,
        "index": rule_member.index,
        "container_scenario": rule_member.container_scenario,
        "prefix": prefix_scenario.value,
        "prefix_path": prefix_path,
        "conditions": conditions,
    }
}

_s3_overlaps_v1_replication_groups[group_key] contains replication_rule if {
    some replication_rule in _s3_overlaps_v1_replication_rules
    group_key := [replication_rule.name, replication_rule.container_scenario]
}

violation contains make_diag_at_source_conditional("E9027", "ERROR", later.name,
    later.prefix_path,
    source_path,
    sprintf("Prefix '%s' of replication rule %d overlaps the Prefix of an earlier replication rule without a Filter", [later.prefix, later.index]),
    "Give replication rules without a Filter disjoint prefixes, or add a Filter, Priority and DeleteMarkerReplication to each rule",
    conditions,
) if {
    cfn_rule_active("E9027")
    some group in _s3_overlaps_v1_replication_groups
    duplicate_scenario_group_within_budget(count(group))
    some earlier in group
    some later in group
    earlier.index < later.index
    _s3_overlaps_prefixes_overlap(earlier.prefix, later.prefix)
    conditions := _scenario_conditions_provably_merged(later.name, earlier.conditions, later.conditions)
    source_path := scenario_source_path(later.name, later.prefix_path, conditions)
}

# A notification event type ending in * covers every event type that shares
# the part before it.
_s3_overlaps_events_overlap(left, right) if left == right

_s3_overlaps_events_overlap(left, right) if {
    endswith(left, ":*")
    startswith(right, trim_suffix(left, "*"))
}

_s3_overlaps_events_overlap(left, right) if {
    endswith(right, ":*")
    startswith(left, trim_suffix(right, "*"))
}

_s3_overlaps_filter_rule_values(filter_rules, kind) := [filter_value |
    some filter_rule in filter_rules
    lower(filter_rule.Name) == kind
    filter_value := filter_rule.Value
]

# A configuration without a prefix or suffix rule matches every key on that
# side. A configuration with two rules of one kind is rejected on its own, so
# it is left out rather than compared on one of its values.
_s3_overlaps_filter_value(filter_rules, kind) := "" if {
    count(_s3_overlaps_filter_rule_values(filter_rules, kind)) == 0
}

_s3_overlaps_filter_value(filter_rules, kind) := filter_values[0] if {
    filter_values := _s3_overlaps_filter_rule_values(filter_rules, kind)
    count(filter_values) == 1
}

_s3_overlaps_notification_filter_rules(null) := []

_s3_overlaps_notification_filter_rules(filter) := filter_rules if {
    filter_rules := filter.S3Key.Rules
    is_array(filter_rules)
    every filter_rule in filter_rules {
        is_object(filter_rule)
        is_string(object.get(filter_rule, "Name", null))
        is_string(object.get(filter_rule, "Value", null))
    }
}

# A configuration without a Filter matches every key.
_s3_overlaps_notification_filter_scenarios(name, configuration_member, _) := [{"value": null, "conditions": {}}] if {
    object.get(configuration_member.value, "Filter", null) == null
}

_s3_overlaps_notification_filter_scenarios(name, configuration_member, filter_path) := resolve_scenarios(name, filter_path) if {
    object.get(configuration_member.value, "Filter", null) != null
}

_s3_overlaps_notification_configurations contains configuration if {
    some name in resources_of_type("AWS::S3::Bucket")
    some list_name in _s3_overlaps_notification_lists
    list_path := concat(".", ["Properties.NotificationConfiguration", list_name])
    some configuration_member in list_member_scenarios(name, list_path)
    configuration_path := sprintf("%s.%d", [list_path, configuration_member.index])
    event_path := concat(".", [configuration_path, "Event"])
    filter_path := concat(".", [configuration_path, "Filter"])
    some event_scenario in resolve_scenarios(name, event_path)
    _scenario_conditions_compatible(name, configuration_member.conditions, event_scenario.conditions)
    event_conditions := object.union(configuration_member.conditions, event_scenario.conditions)
    some filter_scenario in _s3_overlaps_notification_filter_scenarios(name, configuration_member, filter_path)
    _scenario_conditions_compatible(name, event_conditions, filter_scenario.conditions)
    conditions := object.union(event_conditions, filter_scenario.conditions)
    not scenario_uses_unresolved_parameter(name, event_path, conditions)
    not scenario_uses_unresolved_parameter(name, filter_path, conditions)
    event := event_scenario.value
    is_string(event)
    filter_rules := _s3_overlaps_notification_filter_rules(filter_scenario.value)
    configuration := {
        "name": name,
        "list": list_name,
        "index": configuration_member.index,
        "container_scenario": configuration_member.container_scenario,
        "event": event,
        "prefix": _s3_overlaps_filter_value(filter_rules, "prefix"),
        "suffix": _s3_overlaps_filter_value(filter_rules, "suffix"),
        "path": configuration_path,
        "conditions": conditions,
    }
}

# Event types overlap only within one family, such as s3:ObjectCreated, so
# configurations are grouped, and budgeted, per family: a bucket with many
# configurations for unrelated events is compared in full.
_s3_overlaps_event_family(event) := concat(":", array.slice(split(event, ":"), 0, 2))

_s3_overlaps_notification_groups[group_key] contains configuration if {
    some configuration in _s3_overlaps_notification_configurations
    group_key := [configuration.name, _s3_overlaps_event_family(configuration.event)]
}

_s3_overlaps_notification_order(configuration) := [list_position, configuration.index] if {
    some list_position, list_name in _s3_overlaps_notification_lists
    list_name == configuration.list
}

# Members of one list pair only within one alternative of that list; members
# of different lists are independent.
_s3_overlaps_notification_comparable(earlier, later) if {
    earlier.list != later.list
}

_s3_overlaps_notification_comparable(earlier, later) if {
    earlier.list == later.list
    earlier.container_scenario == later.container_scenario
}

violation contains make_diag_at_source_conditional("E9028", "ERROR", later.name,
    later.path,
    source_path,
    sprintf(
        "%s %d (event %s, prefix '%s', suffix '%s') overlaps an earlier notification configuration in event type, prefix and suffix",
        [later.list, later.index, later.event, later.prefix, later.suffix],
    ),
    "Give notification configurations for overlapping event types disjoint prefixes or disjoint suffixes",
    conditions,
) if {
    cfn_rule_active("E9028")
    some group in _s3_overlaps_notification_groups
    duplicate_scenario_group_within_budget(count(group))
    some earlier in group
    some later in group
    _s3_overlaps_notification_order(earlier) < _s3_overlaps_notification_order(later)
    _s3_overlaps_notification_comparable(earlier, later)
    _s3_overlaps_events_overlap(earlier.event, later.event)
    _s3_overlaps_prefixes_overlap(earlier.prefix, later.prefix)
    _s3_overlaps_suffixes_overlap(earlier.suffix, later.suffix)
    conditions := _scenario_conditions_provably_merged(later.name, earlier.conditions, later.conditions)
    source_path := scenario_source_path(later.name, later.path, conditions)
}

package resources

import rego.v1

_s3_lifecycle_rules_path := "Properties.LifecycleConfiguration.Rules"

# S3 moves objects down a fixed storage-class waterfall and never back up, so a
# lifecycle rule must reach each class later than the classes above it.
_s3_lifecycle_transition_rank := {
    "STANDARD_IA": 1,
    "INTELLIGENT_TIERING": 2,
    "ONEZONE_IA": 3,
    "GLACIER_IR": 4,
    "GLACIER": 5,
    "Glacier": 5,
    "DEEP_ARCHIVE": 6,
}

# Objects must stay in the class they leave for its minimum storage duration
# before S3 moves them to another supported lower-cost class.
_s3_lifecycle_transition_minimum_gap(from_class, to_class) := 30 if {
    from_class == "STANDARD_IA"
    to_class in {"INTELLIGENT_TIERING", "ONEZONE_IA", "GLACIER_IR", "GLACIER", "Glacier", "DEEP_ARCHIVE"}
}

_s3_lifecycle_transition_minimum_gap(from_class, to_class) := 30 if {
    from_class == "ONEZONE_IA"
    to_class in {"GLACIER", "Glacier", "DEEP_ARCHIVE"}
}

_s3_lifecycle_transition_minimum_gap(from_class, to_class) := 90 if {
    from_class == "GLACIER_IR"
    to_class in {"GLACIER", "Glacier", "DEEP_ARCHIVE"}
}

_s3_lifecycle_transition_minimum_gap(from_class, to_class) := 90 if {
    from_class in {"GLACIER", "Glacier"}
    to_class == "DEEP_ARCHIVE"
}

# Expand each transition member independently. Conditions on a sibling must not
# make an otherwise unconditional pair conditional or multiply its scenarios.
_s3_lifecycle_transition_scenarios contains transition if {
    some name in resources_of_type("AWS::S3::Bucket")
    some rule_member in list_member_scenarios(name, _s3_lifecycle_rules_path)
    rule_idx := rule_member.index
    some transitions_property in {"Transitions", "NoncurrentVersionTransitions"}
    transitions_path := sprintf("%s.%d.%s", [_s3_lifecycle_rules_path, rule_idx, transitions_property])
    some transition_member in list_member_scenarios(name, transitions_path)
    _scenario_conditions_compatible(name, rule_member.conditions, transition_member.conditions)
    rule_and_member_conditions := object.union(rule_member.conditions, transition_member.conditions)
    transition_path := sprintf("%s.%d", [transitions_path, transition_member.index])
    some value_scenario in resolve_scenarios(name, transition_path)
    _scenario_conditions_compatible(name, rule_and_member_conditions, value_scenario.conditions)
    conditions := object.union(rule_and_member_conditions, value_scenario.conditions)
    authored := value_scenario.value
    is_object(authored)
    storage_class_path := concat(".", [transition_path, "StorageClass"])
    not scenario_uses_unresolved_parameter(name, storage_class_path, conditions)
    storage_class := object.get(authored, "StorageClass", null)
    rank := _s3_lifecycle_transition_rank[storage_class]
    transition := {
        "name": name,
        "rule": rule_idx,
        "rule_container_scenario": rule_member.container_scenario,
        "transitions_property": transitions_property,
        "transitions_container_scenario": transition_member.container_scenario,
        "storage_class": storage_class,
        "rank": rank,
        "authored": authored,
        "transition_path": transition_path,
        "conditions": conditions,
    }
}

_s3_lifecycle_day_transitions contains transition if {
    some scenario in _s3_lifecycle_transition_scenarios
    days_path := concat(".", [scenario.transition_path, "TransitionInDays"])
    not scenario_uses_unresolved_parameter(scenario.name, days_path, scenario.conditions)
    days := coerce_to_integer(object.get(scenario.authored, "TransitionInDays", null))
    transition := {
        "name": scenario.name,
        "rule": scenario.rule,
        "rule_container_scenario": scenario.rule_container_scenario,
        "transitions_property": scenario.transitions_property,
        "transitions_container_scenario": scenario.transitions_container_scenario,
        "storage_class": scenario.storage_class,
        "rank": scenario.rank,
        "days": days,
        "days_path": days_path,
        "conditions": scenario.conditions,
    }
}

_s3_lifecycle_date_transitions contains transition if {
    some scenario in _s3_lifecycle_transition_scenarios
    scenario.transitions_property == "Transitions"
    date_path := concat(".", [scenario.transition_path, "TransitionDate"])
    not scenario_uses_unresolved_parameter(scenario.name, date_path, scenario.conditions)
    timestamp := object.get(scenario.authored, "TransitionDate", null)
    is_string(timestamp)
    regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T`, timestamp)
    date := substring(timestamp, 0, 10)
    transition := {
        "name": scenario.name,
        "rule": scenario.rule,
        "rule_container_scenario": scenario.rule_container_scenario,
        "transitions_container_scenario": scenario.transitions_container_scenario,
        "storage_class": scenario.storage_class,
        "rank": scenario.rank,
        "date": date,
        "date_path": date_path,
        "conditions": scenario.conditions,
    }
}

violation contains make_diag_at_source_conditional("E9016", "ERROR", later.name,
    later.days_path,
    source_path,
    sprintf("Transition to %s at %v days must come after the transition to %s at %v days", [later.storage_class, later.days, earlier.storage_class, earlier.days]),
    sprintf("Set TransitionInDays for %s greater than %v", [later.storage_class, earlier.days]),
    conditions,
) if {
    cfn_rule_active("E9016")
    some earlier in _s3_lifecycle_day_transitions
    some later in _s3_lifecycle_day_transitions
    earlier.name == later.name
    earlier.rule == later.rule
    earlier.rule_container_scenario == later.rule_container_scenario
    earlier.transitions_property == later.transitions_property
    earlier.transitions_container_scenario == later.transitions_container_scenario
    _scenario_conditions_compatible(later.name, earlier.conditions, later.conditions)
    conditions := object.union(earlier.conditions, later.conditions)
    later.rank > earlier.rank
    later.days <= earlier.days
    source_path := scenario_source_path(later.name, later.days_path, conditions)
}

violation contains make_diag_at_source_conditional("E9016", "ERROR", later.name,
    later.date_path,
    source_path,
    sprintf("Transition to %s on %s must come after the transition to %s on %s", [later.storage_class, later.date, earlier.storage_class, earlier.date]),
    sprintf("Set TransitionDate for %s after %s", [later.storage_class, earlier.date]),
    conditions,
) if {
    cfn_rule_active("E9016")
    some earlier in _s3_lifecycle_date_transitions
    some later in _s3_lifecycle_date_transitions
    earlier.name == later.name
    earlier.rule == later.rule
    earlier.rule_container_scenario == later.rule_container_scenario
    earlier.transitions_container_scenario == later.transitions_container_scenario
    _scenario_conditions_compatible(later.name, earlier.conditions, later.conditions)
    conditions := object.union(earlier.conditions, later.conditions)
    later.rank > earlier.rank
    later.date <= earlier.date
    source_path := scenario_source_path(later.name, later.date_path, conditions)
}

violation contains make_diag_at_source_conditional("E9017", "ERROR", later.name,
    later.days_path,
    source_path,
    sprintf("Transition to %s at %v days must be at least %v days after the transition to %s at %v days", [later.storage_class, later.days, gap, earlier.storage_class, earlier.days]),
    sprintf("Set TransitionInDays for %s to at least %v", [later.storage_class, earlier.days + gap]),
    conditions,
) if {
    cfn_rule_active("E9017")
    some earlier in _s3_lifecycle_day_transitions
    some later in _s3_lifecycle_day_transitions
    earlier.name == later.name
    earlier.rule == later.rule
    earlier.rule_container_scenario == later.rule_container_scenario
    earlier.transitions_property == later.transitions_property
    earlier.transitions_container_scenario == later.transitions_container_scenario
    _scenario_conditions_compatible(later.name, earlier.conditions, later.conditions)
    conditions := object.union(earlier.conditions, later.conditions)
    later.rank > earlier.rank
    later.days > earlier.days
    gap := _s3_lifecycle_transition_minimum_gap(earlier.storage_class, later.storage_class)
    later.days - earlier.days < gap
    source_path := scenario_source_path(later.name, later.days_path, conditions)
}

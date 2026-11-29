package resources

import rego.v1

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

# A storage class or schedule supplied by a parameter or another intrinsic is
# only known at deployment, so its default is not folded into the comparison.
_s3_lifecycle_transition_is_literal(name, path) if {
    not is_from_parameter(name, path)
    not is_from_intrinsic(name, path)
}

_s3_lifecycle_day_transitions contains transition if {
    some name in resources_of_type("AWS::S3::Bucket")
    rules := input.resources[name].properties.LifecycleConfiguration.Rules
    is_array(rules)
    some rule_idx, rule in rules
    is_object(rule)
    some transitions_property in {"Transitions", "NoncurrentVersionTransitions"}
    transitions := object.get(rule, transitions_property, null)
    is_array(transitions)
    some transition_idx, authored in transitions
    is_object(authored)
    transition_path := sprintf("Properties.LifecycleConfiguration.Rules.%d.%s.%d", [rule_idx, transitions_property, transition_idx])
    days_path := concat(".", [transition_path, "TransitionInDays"])
    _s3_lifecycle_transition_is_literal(name, concat(".", [transition_path, "StorageClass"]))
    _s3_lifecycle_transition_is_literal(name, days_path)
    storage_class := object.get(authored, "StorageClass", null)
    rank := _s3_lifecycle_transition_rank[storage_class]
    days := coerce_to_integer(object.get(authored, "TransitionInDays", null))
    transition := {
        "name": name,
        "rule": rule_idx,
        "transitions_property": transitions_property,
        "storage_class": storage_class,
        "rank": rank,
        "days": days,
        "days_path": days_path,
    }
}

_s3_lifecycle_date_transitions contains transition if {
    some name in resources_of_type("AWS::S3::Bucket")
    rules := input.resources[name].properties.LifecycleConfiguration.Rules
    is_array(rules)
    some rule_idx, rule in rules
    is_object(rule)
    transitions := object.get(rule, "Transitions", null)
    is_array(transitions)
    some transition_idx, authored in transitions
    is_object(authored)
    transition_path := sprintf("Properties.LifecycleConfiguration.Rules.%d.Transitions.%d", [rule_idx, transition_idx])
    date_path := concat(".", [transition_path, "TransitionDate"])
    _s3_lifecycle_transition_is_literal(name, concat(".", [transition_path, "StorageClass"]))
    _s3_lifecycle_transition_is_literal(name, date_path)
    storage_class := object.get(authored, "StorageClass", null)
    rank := _s3_lifecycle_transition_rank[storage_class]
    timestamp := object.get(authored, "TransitionDate", null)
    is_string(timestamp)
    regex.match(`^\d{4}-\d{2}-\d{2}T`, timestamp)
    date := substring(timestamp, 0, 10)
    transition := {
        "name": name,
        "rule": rule_idx,
        "storage_class": storage_class,
        "rank": rank,
        "date": date,
        "date_path": date_path,
    }
}

violation contains make_diag_full("E9016", "ERROR", later.name,
    later.days_path,
    sprintf("Transition to %s at %v days must come after the transition to %s at %v days", [later.storage_class, later.days, earlier.storage_class, earlier.days]),
    sprintf("Set TransitionInDays for %s greater than %v", [later.storage_class, earlier.days]),
    "") if {
    cfn_rule_active("E9016")
    some earlier in _s3_lifecycle_day_transitions
    some later in _s3_lifecycle_day_transitions
    earlier.name == later.name
    earlier.rule == later.rule
    earlier.transitions_property == later.transitions_property
    later.rank > earlier.rank
    later.days <= earlier.days
}

violation contains make_diag_full("E9016", "ERROR", later.name,
    later.date_path,
    sprintf("Transition to %s on %s must come after the transition to %s on %s", [later.storage_class, later.date, earlier.storage_class, earlier.date]),
    sprintf("Set TransitionDate for %s after %s", [later.storage_class, earlier.date]),
    "") if {
    cfn_rule_active("E9016")
    some earlier in _s3_lifecycle_date_transitions
    some later in _s3_lifecycle_date_transitions
    earlier.name == later.name
    earlier.rule == later.rule
    later.rank > earlier.rank
    later.date <= earlier.date
}

violation contains make_diag_full("E9017", "ERROR", later.name,
    later.days_path,
    sprintf("Transition to %s at %v days must be at least %v days after the transition to %s at %v days", [later.storage_class, later.days, gap, earlier.storage_class, earlier.days]),
    sprintf("Set TransitionInDays for %s to at least %v", [later.storage_class, earlier.days + gap]),
    "") if {
    cfn_rule_active("E9017")
    some earlier in _s3_lifecycle_day_transitions
    some later in _s3_lifecycle_day_transitions
    earlier.name == later.name
    earlier.rule == later.rule
    earlier.transitions_property == later.transitions_property
    later.rank > earlier.rank
    later.days > earlier.days
    gap := _s3_lifecycle_transition_minimum_gap(earlier.storage_class, later.storage_class)
    later.days - earlier.days < gap
}

package resources

import rego.v1

_s3_duplicates_rules_path := "Properties.LifecycleConfiguration.Rules"

_s3_duplicates_intelligent_tiering_path := "Properties.IntelligentTieringConfigurations"

_s3_duplicates_replication_rules_path := "Properties.ReplicationConfiguration.Rules"

_s3_duplicates_normalize("StorageClass", "Glacier") := "GLACIER"

_s3_duplicates_normalize("StorageClass", value) := value if {
	value != "Glacier"
}

# CloudFormation converts a replication rule Priority to an integer before S3
# sees it, so 1, "1" and "01" are one priority.
_s3_duplicates_normalize("Priority", value) := sprintf("%d", [priority]) if {
	priority := coerce_to_integer(value)
}

_s3_duplicates_normalize("Priority", value) := value if {
	not coerce_to_integer(value)
}

_s3_duplicates_normalize(field, value) := value if {
	not field in {"StorageClass", "Priority"}
}

_s3_duplicates_identity(field, ["concrete", value]) := ["concrete", normalized] if {
	value != ""
	normalized := _s3_duplicates_normalize(field, value)
}

_s3_duplicates_identity(_, ["expression", fingerprint]) := ["expression", fingerprint]

_s3_duplicates_list_candidates(name, list_path, field, base_conditions) := candidates if {
	candidates := {candidate |
		some field_scenario in list_member_field_scenarios(name, list_path, field, base_conditions)
		identity := _s3_duplicates_identity(field, field_scenario.identity)
		candidate := {
			"name": name,
			"container_scenario": field_scenario.container_scenario,
			"index": field_scenario.index,
			"path": field_scenario.path,
			"source_path": field_scenario.source_path,
			"identity": identity,
			"conditions": field_scenario.conditions,
		}
	}
}

# General-purpose and directory buckets both reject lifecycle configurations
# that reuse a rule Id, including disabled rules.
_s3_duplicate_candidates contains candidate if {
	cfn_rule_active("E9023")
	some resource_type in {"AWS::S3::Bucket", "AWS::S3Express::DirectoryBucket"}
	some name in resources_of_type(resource_type)
	some value_candidate in _s3_duplicates_list_candidates(
		name,
		_s3_duplicates_rules_path,
		"Id",
		{},
	)
	candidate := object.union(value_candidate, {
		"rule_id": "E9023",
		"group": [name, value_candidate.container_scenario, value_candidate.identity],
		"message": "Lifecycle rule Id appears more than once in this lifecycle configuration",
		"fix": "Give every lifecycle rule its own Id",
	})
}

# S3 validates repeated transition storage classes even when the lifecycle rule
# is disabled, and treats the legacy Glacier spelling as GLACIER.
_s3_duplicate_candidates contains candidate if {
	cfn_rule_active("E9021")
	some name in resources_of_type("AWS::S3::Bucket")
	some rule_member in list_member_scenarios(name, _s3_duplicates_rules_path)
	rule_idx := rule_member.index
	some transitions_property in {"Transitions", "NoncurrentVersionTransitions"}
	object.get(rule_member.value, transitions_property, null) != null
	transitions_path := sprintf("%s.%d.%s", [_s3_duplicates_rules_path, rule_idx, transitions_property])
	some value_candidate in _s3_duplicates_list_candidates(
		name,
		transitions_path,
		"StorageClass",
		rule_member.conditions,
	)
	candidate := object.union(value_candidate, {
		"rule_id": "E9021",
		"group": [
			name,
			rule_idx,
			rule_member.container_scenario,
			transitions_property,
			value_candidate.container_scenario,
			value_candidate.identity,
		],
		"message": sprintf(
			"StorageClass appears more than once in the %s of lifecycle rule %d",
			[transitions_property, rule_idx],
		),
		"fix": "Keep only one transition per storage class in each lifecycle rule",
	})
}

# S3 ANDs tag filters and rejects repeated keys even when the lifecycle rule is
# disabled.
_s3_duplicate_candidates contains candidate if {
	cfn_rule_active("E9022")
	some name in resources_of_type("AWS::S3::Bucket")
	some rule_member in list_member_scenarios(name, _s3_duplicates_rules_path)
	rule_idx := rule_member.index
	object.get(rule_member.value, "TagFilters", null) != null
	tag_filters_path := sprintf("%s.%d.TagFilters", [_s3_duplicates_rules_path, rule_idx])
	some value_candidate in _s3_duplicates_list_candidates(
		name,
		tag_filters_path,
		"Key",
		rule_member.conditions,
	)
	candidate := object.union(value_candidate, {
		"rule_id": "E9022",
		"group": [
			name,
			rule_idx,
			rule_member.container_scenario,
			value_candidate.container_scenario,
			value_candidate.identity,
		],
		"message": sprintf("Tag filter key appears more than once in lifecycle rule %d", [rule_idx]),
		"fix": "Use each tag key at most once per lifecycle rule",
	})
}

# S3 rejects an Intelligent-Tiering configuration that lists one access tier
# more than once. Status is not read, as for the lifecycle checks above.
_s3_duplicate_candidates contains candidate if {
	cfn_rule_active("E9024")
	some name in resources_of_type("AWS::S3::Bucket")
	some configuration_member in list_member_scenarios(name, _s3_duplicates_intelligent_tiering_path)
	configuration_idx := configuration_member.index
	object.get(configuration_member.value, "Tierings", null) != null
	tierings_path := sprintf("%s.%d.Tierings", [_s3_duplicates_intelligent_tiering_path, configuration_idx])
	some value_candidate in _s3_duplicates_list_candidates(
		name,
		tierings_path,
		"AccessTier",
		configuration_member.conditions,
	)
	candidate := object.union(value_candidate, {
		"rule_id": "E9024",
		"group": [
			name,
			configuration_idx,
			configuration_member.container_scenario,
			value_candidate.container_scenario,
			value_candidate.identity,
		],
		"message": sprintf(
			"AccessTier appears more than once in Intelligent-Tiering configuration %d",
			[configuration_idx],
		),
		"fix": "List each access tier at most once per Intelligent-Tiering configuration",
	})
}

# S3 rejects a replication configuration in which two rules share a Priority.
# Status is not read, as for the lifecycle checks above.
_s3_duplicate_candidates contains candidate if {
	cfn_rule_active("E9025")
	some name in resources_of_type("AWS::S3::Bucket")
	some value_candidate in _s3_duplicates_list_candidates(
		name,
		_s3_duplicates_replication_rules_path,
		"Priority",
		{},
	)
	candidate := object.union(value_candidate, {
		"rule_id": "E9025",
		"group": [name, value_candidate.container_scenario, value_candidate.identity],
		"message": "Replication rule Priority appears more than once in this replication configuration",
		"fix": "Give every replication rule its own Priority",
	})
}

# Exact and subset condition witnesses require no satisfiability search. The
# bounded fallback keeps one earliest representative per distinct assignment.
_s3_duplicate_exact_groups[exact_group] contains candidate if {
	some candidate in _s3_duplicate_candidates
	exact_group := array.concat(candidate.group, [candidate.conditions])
}

_s3_duplicate_exact_first_index[exact_group] := first_index if {
	some candidate in _s3_duplicate_exact_groups[exact_group]
	first_index := min({entry.index | some entry in _s3_duplicate_exact_groups[exact_group]})
	candidate.index >= first_index
}

_s3_duplicate_group_candidates[group] contains candidate if {
	some candidate in _s3_duplicate_candidates
	group := candidate.group
}

_s3_duplicate_group_conditions[group] contains conditions if {
	some candidate in _s3_duplicate_group_candidates[group]
	conditions := candidate.conditions
}

_s3_duplicate_condition_representatives[group] contains representative if {
	some candidate in _s3_duplicate_group_candidates[group]
	exact_group := array.concat(candidate.group, [candidate.conditions])
	first_index := _s3_duplicate_exact_first_index[exact_group]
	first_key := min({json.marshal(entry) |
		some entry in _s3_duplicate_exact_groups[exact_group]
		entry.index == first_index
	})
	some representative in _s3_duplicate_exact_groups[exact_group]
	representative.index == first_index
	json.marshal(representative) == first_key
}

_s3_duplicate_conditions_subset(subset, superset) if {
	every condition, value in subset {
		object.get(superset, condition, null) == value
	}
}

_s3_duplicate_cross_condition_group(group) if {
	count(_s3_duplicate_group_conditions[group]) > 1
}

_s3_duplicate_has_earlier_exact(candidate) if {
	exact_group := array.concat(candidate.group, [candidate.conditions])
	_s3_duplicate_exact_first_index[exact_group] < candidate.index
}

_s3_duplicate_subset_conditions(earlier, candidate) := candidate.conditions if {
	_s3_duplicate_conditions_subset(earlier.conditions, candidate.conditions)
}

_s3_duplicate_subset_conditions(earlier, candidate) := earlier.conditions if {
	_s3_duplicate_conditions_subset(candidate.conditions, earlier.conditions)
}

_s3_duplicate_subset_witness(candidate) := witness.conditions if {
	witnesses := {witness |
		some earlier in _s3_duplicate_condition_representatives[candidate.group]
		earlier.index < candidate.index
		conditions := _s3_duplicate_subset_conditions(earlier, candidate)
		witness := {"index": earlier.index, "conditions": conditions}
	}
	count(witnesses) > 0
	first_key := min({[entry.index, json.marshal(entry.conditions)] | some entry in witnesses})
	some witness in witnesses
	[witness.index, json.marshal(witness.conditions)] == first_key
}

_s3_duplicate_has_earlier_subset(candidate) if {
	conditions := _s3_duplicate_subset_witness(candidate)
	is_object(conditions)
}

_s3_duplicate_cross_condition_witness(candidate) := conditions if {
	_s3_duplicate_cross_condition_group(candidate.group)
	not _s3_duplicate_has_earlier_exact(candidate)
	conditions := _s3_duplicate_subset_witness(candidate)
}

_s3_duplicate_cross_condition_witness(candidate) := witness.conditions if {
	_s3_duplicate_cross_condition_group(candidate.group)
	not _s3_duplicate_has_earlier_exact(candidate)
	not _s3_duplicate_has_earlier_subset(candidate)
	some earlier in _s3_duplicate_condition_representatives[candidate.group]
	earlier.index < candidate.index
	duplicate_scenario_group_within_budget(count(_s3_duplicate_group_conditions[candidate.group]))
	witnesses := {witness |
		some representative in _s3_duplicate_condition_representatives[candidate.group]
		representative.index < candidate.index
		conditions := _scenario_conditions_provably_merged(
			candidate.name,
			representative.conditions,
			candidate.conditions,
		)
		witness := {"index": representative.index, "conditions": conditions}
	}
	count(witnesses) > 0
	first_key := min({[entry.index, json.marshal(entry.conditions)] | some entry in witnesses})
	some witness in witnesses
	[witness.index, json.marshal(witness.conditions)] == first_key
}

_s3_duplicate_diagnostic_conditions(candidate) := conditions if {
	exact := {candidate.conditions |
		exact_group := array.concat(candidate.group, [candidate.conditions])
		_s3_duplicate_exact_first_index[exact_group] < candidate.index
	}
	cross := {witness | witness := _s3_duplicate_cross_condition_witness(candidate)}
	conditions := exact | cross
}

violation contains make_diag_at_source_conditional("E9021", "ERROR", candidate.name,
	candidate.path,
	candidate.source_path,
	candidate.message,
	candidate.fix,
	conditions,
) if {
	cfn_rule_active("E9021")
	some candidate in _s3_duplicate_candidates
	candidate.rule_id == "E9021"
	some conditions in _s3_duplicate_diagnostic_conditions(candidate)
}

violation contains make_diag_at_source_conditional("E9022", "ERROR", candidate.name,
	candidate.path,
	candidate.source_path,
	candidate.message,
	candidate.fix,
	conditions,
) if {
	cfn_rule_active("E9022")
	some candidate in _s3_duplicate_candidates
	candidate.rule_id == "E9022"
	some conditions in _s3_duplicate_diagnostic_conditions(candidate)
}

violation contains make_diag_at_source_conditional("E9023", "ERROR", candidate.name,
	candidate.path,
	candidate.source_path,
	candidate.message,
	candidate.fix,
	conditions,
) if {
	cfn_rule_active("E9023")
	some candidate in _s3_duplicate_candidates
	candidate.rule_id == "E9023"
	some conditions in _s3_duplicate_diagnostic_conditions(candidate)
}

violation contains make_diag_at_source_conditional("E9024", "ERROR", candidate.name,
	candidate.path,
	candidate.source_path,
	candidate.message,
	candidate.fix,
	conditions,
) if {
	cfn_rule_active("E9024")
	some candidate in _s3_duplicate_candidates
	candidate.rule_id == "E9024"
	some conditions in _s3_duplicate_diagnostic_conditions(candidate)
}

violation contains make_diag_at_source_conditional("E9025", "ERROR", candidate.name,
	candidate.path,
	candidate.source_path,
	candidate.message,
	candidate.fix,
	conditions,
) if {
	cfn_rule_active("E9025")
	some candidate in _s3_duplicate_candidates
	candidate.rule_id == "E9025"
	some conditions in _s3_duplicate_diagnostic_conditions(candidate)
}

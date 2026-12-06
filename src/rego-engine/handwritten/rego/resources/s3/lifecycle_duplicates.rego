package resources

import rego.v1

_s3_lifecycle_duplicates_rules_path := "Properties.LifecycleConfiguration.Rules"

# A value sourced from a parameter or intrinsic can vary at deployment, so a
# parameter default or one branch of a condition is not folded into the
# comparison.
_s3_lifecycle_duplicates_is_literal(name, path) if {
	not is_from_parameter(name, path)
	not is_from_intrinsic(name, path)
}

# S3 accepts the legacy "Glacier" spelling alongside "GLACIER"; both name the
# same storage class.
_s3_lifecycle_duplicates_canonical_class(value) := "GLACIER" if {
	value == "Glacier"
}

_s3_lifecycle_duplicates_canonical_class(value) := value if {
	is_string(value)
	value != "Glacier"
}

# S3 rejects a lifecycle rule that transitions to the same storage class
# twice: "'StorageClass' must be different for 'Transition' actions in same
# 'Rule'". The constraint applies to current and noncurrent transitions
# alike, and to disabled rules as well.
violation contains make_diag_full("E9021", "ERROR", name,
	later_path,
	sprintf("StorageClass %s appears more than once in the %s of lifecycle rule %d", [storage_class, transitions_property, rule_idx]),
	"Keep only one transition per storage class in each lifecycle rule",
	"") if {
	cfn_rule_active("E9021")
	some name in resources_of_type("AWS::S3::Bucket")
	rules := input.resources[name].properties.LifecycleConfiguration.Rules
	is_array(rules)
	some rule_idx, rule in rules
	is_object(rule)
	some transitions_property in {"Transitions", "NoncurrentVersionTransitions"}
	transitions := object.get(rule, transitions_property, null)
	is_array(transitions)
	some earlier_idx, later_idx
	earlier_idx < later_idx
	earlier := transitions[earlier_idx]
	later := transitions[later_idx]
	is_object(earlier)
	is_object(later)
	earlier_path := sprintf("%s.%d.%s.%d.StorageClass", [_s3_lifecycle_duplicates_rules_path, rule_idx, transitions_property, earlier_idx])
	later_path := sprintf("%s.%d.%s.%d.StorageClass", [_s3_lifecycle_duplicates_rules_path, rule_idx, transitions_property, later_idx])
	_s3_lifecycle_duplicates_is_literal(name, earlier_path)
	_s3_lifecycle_duplicates_is_literal(name, later_path)
	earlier_class := _s3_lifecycle_duplicates_canonical_class(object.get(earlier, "StorageClass", null))
	storage_class := _s3_lifecycle_duplicates_canonical_class(object.get(later, "StorageClass", null))
	storage_class != ""
	earlier_class == storage_class
}

# S3 ANDs a rule's tag filters and rejects a repeated key: "Duplicate Tag
# Keys are not allowed."
violation contains make_diag_full("E9022", "ERROR", name,
	later_path,
	sprintf("Tag filter key %s appears more than once in lifecycle rule %d", [key, rule_idx]),
	"Use each tag key at most once per lifecycle rule",
	"") if {
	cfn_rule_active("E9022")
	some name in resources_of_type("AWS::S3::Bucket")
	rules := input.resources[name].properties.LifecycleConfiguration.Rules
	is_array(rules)
	some rule_idx, rule in rules
	is_object(rule)
	tag_filters := object.get(rule, "TagFilters", null)
	is_array(tag_filters)
	some earlier_idx, later_idx
	earlier_idx < later_idx
	earlier := tag_filters[earlier_idx]
	later := tag_filters[later_idx]
	is_object(earlier)
	is_object(later)
	earlier_path := sprintf("%s.%d.TagFilters.%d.Key", [_s3_lifecycle_duplicates_rules_path, rule_idx, earlier_idx])
	later_path := sprintf("%s.%d.TagFilters.%d.Key", [_s3_lifecycle_duplicates_rules_path, rule_idx, later_idx])
	_s3_lifecycle_duplicates_is_literal(name, earlier_path)
	_s3_lifecycle_duplicates_is_literal(name, later_path)
	earlier_key := object.get(earlier, "Key", null)
	is_string(earlier_key)
	key := object.get(later, "Key", null)
	is_string(key)
	key != ""
	earlier_key == key
}

# S3 rejects a lifecycle configuration that reuses a rule id: "Rule ID must
# be unique. Found same ID for more than one rule".
violation contains make_diag_full("E9023", "ERROR", name,
	later_path,
	sprintf("Lifecycle rule id %s is used by both rule %d and rule %d", [id, earlier_idx, later_idx]),
	"Give every lifecycle rule its own Id",
	"") if {
	cfn_rule_active("E9023")
	some name in resources_of_type("AWS::S3::Bucket")
	rules := input.resources[name].properties.LifecycleConfiguration.Rules
	is_array(rules)
	some earlier_idx, later_idx
	earlier_idx < later_idx
	earlier := rules[earlier_idx]
	later := rules[later_idx]
	is_object(earlier)
	is_object(later)
	earlier_path := sprintf("%s.%d.Id", [_s3_lifecycle_duplicates_rules_path, earlier_idx])
	later_path := sprintf("%s.%d.Id", [_s3_lifecycle_duplicates_rules_path, later_idx])
	_s3_lifecycle_duplicates_is_literal(name, earlier_path)
	_s3_lifecycle_duplicates_is_literal(name, later_path)
	earlier_id := object.get(earlier, "Id", null)
	is_string(earlier_id)
	id := object.get(later, "Id", null)
	is_string(id)
	id != ""
	earlier_id == id
}

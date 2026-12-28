package resources

import rego.v1

# Build the resource type → base BDM path map from the table.
# Paths are of the form "Resources/<type>/Properties/.../BlockDeviceMappings/*/Ebs"
# We extract the type and the base path up to but NOT including the /*/Ebs suffix.
_ebs_bdm_paths[rtype] := base_path if {
    some raw_path in data.rule_tables.ebs_iops_property_paths
    parts := split(raw_path, "/")
    count(parts) > 2
    parts[0] == "Resources"
    rtype := parts[1]
    _wildcard_count(parts) == 1
    prop_parts := array.slice(parts, 2, count(parts))
    star_idx := _first_star_idx(prop_parts)
    base_parts := array.slice(prop_parts, 0, star_idx)
    base_path := concat(".", base_parts)
}

# Double-wildcard paths (e.g. SpotFleet): outer_prefix/*/middle/*/Ebs
# Yields the path used for nested lookup and its dotted diagnostic form.
_ebs_double_wildcard[rtype] := {"outer_prefix": outer_prefix, "middle_path": middle_parts, "middle_segments": middle_segs} if {
    some raw_path in data.rule_tables.ebs_iops_property_paths
    parts := split(raw_path, "/")
    count(parts) > 2
    parts[0] == "Resources"
    rtype := parts[1]
    _wildcard_count(parts) == 2
    prop_parts := array.slice(parts, 2, count(parts))
    first_star := _first_star_idx(prop_parts)
    outer_parts := array.slice(prop_parts, 0, first_star)
    outer_prefix := concat(".", outer_parts)
    # Segments between the two wildcards: slice from first_star+1, find next star
    after_first := array.slice(prop_parts, first_star + 1, count(prop_parts))
    second_star := _first_star_idx(after_first)
    middle_parts := array.slice(after_first, 0, second_star)
    middle_segs := concat(".", middle_parts)
}

_wildcard_count(parts) := count([p | some p in parts; p == "*"])

# Find the minimum index in arr where arr[idx] == "*"
_first_star_idx(arr) := min_idx if {
    stars := [idx | some idx, v in arr; v == "*"]
    count(stars) > 0
    min_idx := min(stars)
}

# (min, max, required) Iops bounds per volume type.
_provisioned_iops_bounds := {
    "io1": {"min": 100, "max": 64000, "required": true},
    "io2": {"min": 100, "max": 256000, "required": true},
}

_ebs_iops_bounds(_, vtype) := _provisioned_iops_bounds[vtype]

_ebs_iops_bounds("AWS::EC2::Instance", "gp3") := {"min": 100, "max": 80000, "required": false}
_ebs_iops_bounds("AWS::AutoScaling::LaunchConfiguration", "gp3") := {"min": 3000, "max": 16000, "required": false}

_ebs_iops_message(ebs, bounds, _) := sprintf("'Iops' is a required property when 'VolumeType' has a value of '%s'", [ebs.VolumeType]) if {
    bounds.required
    object.get(ebs, "Iops", null) == null
}

_ebs_iops_message(ebs, bounds, true) := sprintf("%d is less than the minimum of %d", [iops, bounds.min]) if {
    iops := coerce_to_integer(ebs.Iops)
    iops < bounds.min
}

_ebs_iops_message(ebs, bounds, true) := sprintf("%d is greater than the maximum of %d", [iops, bounds.max]) if {
    iops := coerce_to_integer(ebs.Iops)
    iops > bounds.max
}

violation contains make_diag_at_source_conditional("E3671", "ERROR", name, iops_path, source_path, message, "", conditions) if {
    cfn_rule_active("E3671")
    some resource_type in {"AWS::EC2::Instance", "AWS::AutoScaling::LaunchConfiguration"}
    some name in resources_of_type(resource_type)
    mapping_indices := {member.index | some member in list_member_scenarios(name, "Properties.BlockDeviceMappings")}
    some index in mapping_indices
    ebs_path := sprintf("Properties.BlockDeviceMappings.%d.Ebs", [index])
    some scenario in object_field_scenarios(name, ebs_path, ["VolumeType", "Iops"])
    conditions := _scenario_conditions_provably_merged(name, scenario.conditions, {})
    not scenario_uses_unresolved_parameter(name, concat(".", [ebs_path, "VolumeType"]), conditions)
    bounds := _ebs_iops_bounds(resource_type, scenario.value.VolumeType)
    iops_path := concat(".", [ebs_path, "Iops"])
    parameter := scenario_uses_unresolved_parameter(name, iops_path, conditions)
    message := _ebs_iops_message(scenario.value, bounds, parameter == false)
    source_path := scenario_source_path(name, iops_path, conditions)
}

package resources

import rego.v1

_resource_scenario_reachable(name, conditions) if {
    resource_condition := object.get(input.resources[name], "condition", null)
    resource_condition in {null, ""}
    is_satisfiable(conditions)
}

_resource_scenario_reachable(name, conditions) if {
    resource_condition := object.get(input.resources[name], "condition", null)
    is_string(resource_condition)
    resource_condition != ""
    object.get(conditions, resource_condition, true) == true
    is_satisfiable(object.union(conditions, {resource_condition: true}))
}

_scenario_conditions_compatible(name, left, right) if {
    every condition, value in left {
        object.get(right, condition, value) == value
    }
    _resource_scenario_reachable(name, object.union(left, right))
}

# Strict counterparts for rules that emit a finding on the merged scenario: an
# assignment whose satisfiability a spent search budget leaves unknown is not
# treated as reachable, and a resource condition required for deployment stays
# in the returned diagnostic witness.
_resource_scenario_provable_conditions(name, conditions) := conditions if {
    resource_condition := object.get(input.resources[name], "condition", null)
    resource_condition in {null, ""}
    is_provably_satisfiable(conditions)
}

_resource_scenario_provable_conditions(name, conditions) := merged if {
    resource_condition := object.get(input.resources[name], "condition", null)
    is_string(resource_condition)
    resource_condition != ""
    object.get(conditions, resource_condition, true) == true
    merged := object.union(conditions, {resource_condition: true})
    is_provably_satisfiable(merged)
}

_scenario_conditions_provably_merged(name, left, right) := conditions if {
    every condition, value in left {
        object.get(right, condition, value) == value
    }
    conditions := _resource_scenario_provable_conditions(name, object.union(left, right))
}

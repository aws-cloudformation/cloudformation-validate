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

# The items of the list at `path` in each provably reachable deployment that
# authors it as a list, each addressed by its effective index path. A whole list
# selected by Fn::If contributes its branches' items under each branch's
# conditions; a branch that omits the property or supplies the list from a
# parameter or intrinsic function has no items known before deployment and
# contributes none. Conditions nested inside an item are left to the per-item
# resolution, so a literal list yields exactly one scenario per item.
_list_item_scenarios(name, path) := {scenario |
    some alternative in outer_scenarios(name, path)
    is_array(alternative.value)
    conditions := _resource_scenario_provable_conditions(name, alternative.conditions)
    some index, _ in alternative.value
    scenario := {"path": sprintf("%s.%d", [path, index]), "conditions": conditions}
}

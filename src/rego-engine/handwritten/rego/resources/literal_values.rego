package resources

import rego.v1

# The value authored at `path` in each provably reachable deployment of the
# resource, with the conditions that select it. A deployment whose value is
# supplied by a parameter or intrinsic function is left out, because that value is
# unknown before deployment.
_literal_value_scenarios(name, path) := {scenario |
    some candidate in resolve_scenarios(name, path)
    conditions := _resource_scenario_provable_conditions(name, candidate.conditions)
    _is_authored_literal(name, path, conditions)
    scenario := {"value": candidate.value, "conditions": conditions}
}

# Whether the value at `effective_path` in the deployment `conditions` is authored
# literally rather than supplied by a parameter or intrinsic function, whose value
# is unknown before deployment.
_is_authored_literal(name, effective_path, conditions) if {
    source_path := scenario_source_path(name, effective_path, conditions)
    not is_from_intrinsic(name, source_path)
    not is_from_parameter(name, source_path)
}

_literal_string_scenarios(name, path) := {scenario |
    some scenario in _literal_value_scenarios(name, path)
    is_string(scenario.value)
}

# The condition assignment under which the resource is created, when a deployment
# provably satisfies it.
_resource_creation_conditions(name) := _resource_scenario_provable_conditions(name, {})

# The resource of `resource_type` that the property at `path` references with a
# `Ref` or `Fn::GetAtt` in each provably reachable deployment of the resource.
_referenced_resource_scenarios(name, path, resource_type) := {scenario |
    some candidate in reference_scenarios(name, path)
    input.resources[candidate.target].resourceType == resource_type
    conditions := _resource_scenario_provable_conditions(name, candidate.conditions)
    scenario := {"value": candidate.target, "conditions": conditions}
}

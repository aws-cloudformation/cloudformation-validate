package resources

import rego.v1

# The extension contract applies only to the table-level throughput object, not
# global secondary indexes. The order matches schema validation when both values
# fail in one deployment.
_on_demand_capacity_properties := [
    {"name": "ReadCapacityUnits", "order": 0},
    {"name": "WriteCapacityUnits", "order": 1},
]

_on_demand_nonzero_throughput_candidates(name) := {candidate |
    some billing_mode in _literal_string_scenarios(name, "Properties.BillingMode")
    billing_mode.value == "PAY_PER_REQUEST"
    some capacity_property in _on_demand_capacity_properties
    capacity_path := sprintf("Properties.ProvisionedThroughput.%s", [capacity_property.name])
    some capacity in _literal_value_scenarios(name, capacity_path)
    coerce_to_integer(capacity.value) != 0
    conditions := _scenario_conditions_provably_merged(name, billing_mode.conditions, capacity.conditions)
    candidate := {
        "conditions": conditions,
        "order": capacity_property.order,
        "path": capacity_path,
        "property": capacity_property.name,
    }
}

_has_earlier_on_demand_candidate(candidates, candidate) if {
    some other in candidates
    other.conditions == candidate.conditions
    other.order < candidate.order
}

violation contains make_diag_at_source_conditional("E3638", "ERROR", name,
    candidate.path,
    source_path,
    "0 was expected",
    sprintf("Set %s to 0 or remove ProvisionedThroughput", [candidate.property]),
    candidate.conditions,
) if {
    cfn_rule_active("E3638")
    some name in resources_of_type("AWS::DynamoDB::Table")
    candidates := _on_demand_nonzero_throughput_candidates(name)
    some candidate in candidates
    not _has_earlier_on_demand_candidate(candidates, candidate)
    source_path := scenario_source_path(name, candidate.path, candidate.conditions)
}

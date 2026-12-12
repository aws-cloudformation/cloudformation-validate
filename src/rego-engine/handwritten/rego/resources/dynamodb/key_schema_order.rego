package resources

import rego.v1

# DynamoDB requires a composite key schema to list the partition key before the
# optional sort key.
_dynamodb_key_type_order := [
    {"index": 0, "value": "HASH"},
    {"index": 1, "value": "RANGE"},
]

violation contains make_diag_at_source_conditional("E3002", "ERROR", name,
    key_type_path,
    source_path,
    sprintf("'%s' was expected", [expected.value]),
    sprintf("Set KeyType to %s", [expected.value]),
    conditions,
) if {
    cfn_rule_active("E3002")
    some name in resources_of_type("AWS::DynamoDB::Table")
    some key_schema in resolve_scenarios(name, "Properties.KeySchema")
    is_array(key_schema.value)
    some expected in _dynamodb_key_type_order
    count(key_schema.value) > expected.index
    item := key_schema.value[expected.index]
    is_object(item)
    actual := object.get(item, "KeyType", null)
    is_string(actual)
    actual != expected.value
    conditions := _resource_scenario_provable_conditions(name, key_schema.conditions)
    key_type_path := sprintf("Properties.KeySchema.%d.KeyType", [expected.index])
    source_path := scenario_source_path(name, key_type_path, conditions)
}

package resources

import rego.v1

_private_ip_resource_types := {"AWS::EC2::Instance", "AWS::EC2::NetworkInterface"}

_primary_conflict_message := "'Primary' cannot be true when 'PrivateIpAddress' is specified"

_primary_conflict_fix := "Remove PrivateIpAddress or set Primary to false"

# Each item of the list at `list_path` in the deployments identified by
# `conditions`, as its path and the joined assignment.
_list_items_under(name, list_path, conditions) := {item |
    some candidate in _list_item_scenarios(name, list_path)
    joined := _scenario_conditions_provably_merged(name, conditions, candidate.conditions)
    item := {"path": candidate.path, "conditions": joined}
}

# The path of each address specification in the list at `list_path` that marks
# its address primary with a literal value, with the deployment that selects it.
_primary_address_scenarios(name, list_path, conditions) := {scenario |
    some specification in _list_items_under(name, list_path, conditions)
    primary_path := sprintf("%s.Primary", [specification.path])
    some primary in _rendered_value_scenarios(name, primary_path, specification.conditions)
    coerce_to_bool(primary.value) == true
    _is_authored_literal(name, primary_path, primary.conditions)
    scenario := {"path": primary_path, "conditions": primary.conditions}
}

# A resource's PrivateIpAddress is already its primary address, so EC2 rejects a
# second designation of a primary address beside it.
violation contains make_diag_at_source_conditional("E3674", "ERROR", name,
    primary.path,
    source_path,
    _primary_conflict_message,
    _primary_conflict_fix,
    primary.conditions,
) if {
    cfn_rule_active("E3674")
    some resource_type in _private_ip_resource_types
    some name in resources_of_type(resource_type)
    some presence in _property_presence_scenarios(name, "PrivateIpAddress")
    some primary in _primary_address_scenarios(name, "Properties.PrivateIpAddresses", presence)
    source_path := scenario_source_path(name, primary.path, primary.conditions)
}

# An instance that specifies PrivateIpAddress cannot also address a network
# interface it creates.
violation contains make_diag_at_source_conditional("E3674", "ERROR", name,
    address_path,
    source_path,
    "'PrivateIpAddress' is not allowed in a network interface when the instance specifies 'PrivateIpAddress'",
    "Specify the private IP address on the instance or on the network interface, not both",
    address.conditions,
) if {
    cfn_rule_active("E3674")
    some name in resources_of_type("AWS::EC2::Instance")
    some presence in _property_presence_scenarios(name, "PrivateIpAddress")
    some interface in _list_items_under(name, "Properties.NetworkInterfaces", presence)
    address_path := sprintf("%s.PrivateIpAddress", [interface.path])
    some address in _rendered_value_scenarios(name, address_path, interface.conditions)
    address.value != null
    source_path := scenario_source_path(name, address_path, address.conditions)
}

violation contains make_diag_at_source_conditional("E3674", "ERROR", name,
    primary.path,
    source_path,
    _primary_conflict_message,
    _primary_conflict_fix,
    primary.conditions,
) if {
    cfn_rule_active("E3674")
    some name in resources_of_type("AWS::EC2::Instance")
    some presence in _property_presence_scenarios(name, "PrivateIpAddress")
    some interface in _list_items_under(name, "Properties.NetworkInterfaces", presence)
    some primary in _primary_address_scenarios(name, sprintf("%s.PrivateIpAddresses", [interface.path]), interface.conditions)
    source_path := scenario_source_path(name, primary.path, primary.conditions)
}

package resources

import rego.v1

# The port value that stands for every port of a TCP or UDP rule and, in the ICMP
# position, for every type or code.
_all_ports := -1

_icmp_protocols := {"icmp", "1", "icmpv6", "58"}

# How a rule's ports pair when one of them is -1: a TCP or UDP rule that opens
# every port must say so at both ends, an ICMP rule that matches every type must
# also match every code, and a rule for every protocol carries no port constraint.
_all_ports_pairing(protocol) := "unconstrained" if {
    lower(coerce_to_string(protocol)) == "-1"
} else := "from_port_only" if {
    lower(coerce_to_string(protocol)) in _icmp_protocols
} else := "both_directions"

_all_ports_directions("from_port_only") := {["FromPort", "ToPort"]}

_all_ports_directions("both_directions") := {["FromPort", "ToPort"], ["ToPort", "FromPort"]}

_rule_protocol_literal_or_absent(name, rule, rule_path, conditions) if {
    object.get(rule, "IpProtocol", null) == null
}

_rule_protocol_literal_or_absent(name, rule, rule_path, conditions) if {
    object.get(rule, "IpProtocol", null) != null
    _is_authored_literal(name, sprintf("%s.IpProtocol", [rule_path]), conditions)
}

# The port the rule authors under `property_name`: present with its literal value,
# or absent; undefined when the value is unknown before deployment.
_literal_rule_port(name, rule, rule_path, property_name, conditions) := {"present": false} if {
    object.get(rule, property_name, null) == null
}

_literal_rule_port(name, rule, rule_path, property_name, conditions) := {"present": true, "value": port} if {
    authored := object.get(rule, property_name, null)
    authored != null
    port := coerce_to_integer(authored)
    _is_authored_literal(name, sprintf("%s.%s", [rule_path, property_name]), conditions)
}

_is_all_ports(port) if {
    port.present
    port.value == _all_ports
}

_paired_anchor_path(rule_path, paired_property, paired) := sprintf("%s.%s", [rule_path, paired_property]) if paired.present

_paired_anchor_path(rule_path, paired_property, paired) := rule_path if not paired.present

# Each port of the rule that is -1 while its pair is a specific port or missing.
_unpaired_all_ports_candidates(name, rule, rule_path, conditions) := {candidate |
    _rule_protocol_literal_or_absent(name, rule, rule_path, conditions)
    some direction in _all_ports_directions(_all_ports_pairing(object.get(rule, "IpProtocol", null)))
    all_ports_property := direction[0]
    paired_property := direction[1]
    _is_all_ports(_literal_rule_port(name, rule, rule_path, all_ports_property, conditions))
    paired := _literal_rule_port(name, rule, rule_path, paired_property, conditions)
    not _is_all_ports(paired)
    candidate := {
        "path": _paired_anchor_path(rule_path, paired_property, paired),
        "message": sprintf("%s must be %v when %s is %v", [paired_property, _all_ports, all_ports_property, _all_ports]),
        "fix": sprintf("Set %s to %v", [paired_property, _all_ports]),
    }
}

# The rendered scenarios of one field of the inline rule at `rule_path`; a field
# with no authored value renders as null so the pairing check can tell an absent
# port from one unknown before deployment.
_rule_field_scenarios(name, rule_path, field, conditions) := scenarios if {
    scenarios := _rendered_value_scenarios(name, sprintf("%s.%s", [rule_path, field]), conditions)
    count(scenarios) > 0
} else := {{"value": null, "conditions": conditions}}

# The protocol and ports of the inline rule joined into one object per provably
# reachable deployment; each field is rendered on its own so the rule's other
# fields never multiply the scenarios.
_rule_port_scenarios(name, rule_path, conditions) := {scenario |
    some protocol in _rule_field_scenarios(name, rule_path, "IpProtocol", conditions)
    some from_port in _rule_field_scenarios(name, rule_path, "FromPort", protocol.conditions)
    some to_port in _rule_field_scenarios(name, rule_path, "ToPort", from_port.conditions)
    scenario := {
        "rule": {"IpProtocol": protocol.value, "FromPort": from_port.value, "ToPort": to_port.value},
        "conditions": to_port.conditions,
    }
}

# A port of -1 opens every port of a TCP or UDP rule, or every ICMP type or code,
# only when the paired port agrees, so EC2 rejects a rule that pairs it with a
# specific port. Inline rules are judged in each provably reachable deployment.
violation contains make_diag_at_source_conditional("E3688", "ERROR", name,
    candidate.path,
    source_path,
    candidate.message,
    candidate.fix,
    scenario.conditions,
) if {
    cfn_rule_active("E3688")
    some name in resources_of_type("AWS::EC2::SecurityGroup")
    some direction in {"SecurityGroupIngress", "SecurityGroupEgress"}
    some rule in _list_item_scenarios(name, sprintf("Properties.%s", [direction]))
    some scenario in _rule_port_scenarios(name, rule.path, rule.conditions)
    some candidate in _unpaired_all_ports_candidates(name, scenario.rule, rule.path, scenario.conditions)
    source_path := scenario_source_path(name, candidate.path, scenario.conditions)
}

# Standalone rule resources carry one rule each at the top level of Properties.
violation contains make_diag_at_source_conditional("E3688", "ERROR", name,
    candidate.path,
    source_path,
    candidate.message,
    candidate.fix,
    conditions,
) if {
    cfn_rule_active("E3688")
    some rule_type in {"AWS::EC2::SecurityGroupIngress", "AWS::EC2::SecurityGroupEgress"}
    some name in resources_of_type(rule_type)
    some scenario in properties_scenarios(name, ["IpProtocol", "FromPort", "ToPort"])
    conditions := _resource_scenario_provable_conditions(name, scenario.conditions)
    some candidate in _unpaired_all_ports_candidates(name, scenario.properties, "Properties", conditions)
    source_path := scenario_source_path(name, candidate.path, conditions)
}

package resources

import rego.v1

# The security groups referenced by the members of the list at `path` in each
# reachable deployment.
_referenced_security_group_scenarios(name, path) := {security_group |
    some member in _list_item_scenarios(name, path)
    some referenced in _referenced_resource_scenarios(name, member.path, "AWS::EC2::SecurityGroup")
    conditions := _scenario_conditions_provably_merged(name, member.conditions, referenced.conditions)
    security_group := {"value": referenced.value, "conditions": conditions}
}

# The subnet each network interface of a launch template names, in the deployments
# that author both the interface and the subnet reference.
_launch_template_interface_subnet_scenarios(name) := {subnet |
    some interface in _list_item_scenarios(name, "Properties.LaunchTemplateData.NetworkInterfaces")
    some referenced in _referenced_resource_scenarios(name, sprintf("%s.SubnetId", [interface.path]), "AWS::EC2::Subnet")
    conditions := _scenario_conditions_provably_merged(name, interface.conditions, referenced.conditions)
    subnet := {"interface_path": interface.path, "value": referenced.value, "conditions": conditions}
}

# Instance-level security groups apply to every network interface, so each is
# paired with every interface's subnet; a group set on one interface applies to
# that interface alone, so it is paired with that interface's subnet only.
_launch_template_security_group_subnet_pairings(name) := instance_level | interface_level if {
    instance_level := {pairing |
        some security_group in _referenced_security_group_scenarios(name, "Properties.LaunchTemplateData.SecurityGroupIds")
        some subnet in _launch_template_interface_subnet_scenarios(name)
        conditions := _scenario_conditions_provably_merged(name, security_group.conditions, subnet.conditions)
        pairing := {"security_group": security_group.value, "subnet": subnet.value, "conditions": conditions}
    }
    interface_level := {pairing |
        some subnet in _launch_template_interface_subnet_scenarios(name)
        some security_group in _referenced_security_group_scenarios(name, sprintf("%s.Groups", [subnet.interface_path]))
        conditions := _scenario_conditions_provably_merged(name, security_group.conditions, subnet.conditions)
        pairing := {"security_group": security_group.value, "subnet": subnet.value, "conditions": conditions}
    }
}

# How a resource names its VPC in each reachable deployment, when two such names
# can be compared: a VPC declared in this template, or a literal VPC ID. A declared
# VPC and a literal VPC ID are never compared, because nothing in the template
# rules out that they name the same VPC.
_vpc_reference_scenarios(name) := declared | literal if {
    declared := {{"kind": "declared", "name": vpc.value, "conditions": vpc.conditions} |
        some vpc in _referenced_resource_scenarios(name, "Properties.VpcId", "AWS::EC2::VPC")
    }
    literal := {{"kind": "literal", "name": vpc_id.value, "conditions": vpc_id.conditions} |
        some vpc_id in _literal_string_scenarios(name, "Properties.VpcId")
    }
}

# An instance launched from the template sits in the VPC of its network interface
# subnets, so every security group it names must belong to that VPC in every
# reachable deployment of the template.
violation contains make_diag_at_source_conditional("E3714", "ERROR", pairing.security_group,
    "Properties.VpcId",
    source_path,
    sprintf("Security group VPC '%s' does not match VPC '%s' of a subnet in the same launch template", [
        security_group_vpc.name,
        subnet_vpc.name,
    ]),
    "Use security groups and subnets from the same VPC",
    conditions,
) if {
    cfn_rule_active("E3714")
    some name in resources_of_type("AWS::EC2::LaunchTemplate")
    some pairing in _launch_template_security_group_subnet_pairings(name)
    some security_group_vpc in _vpc_reference_scenarios(pairing.security_group)
    some subnet_vpc in _vpc_reference_scenarios(pairing.subnet)
    security_group_vpc.kind == subnet_vpc.kind
    security_group_vpc.name != subnet_vpc.name
    vpc_conditions := _scenario_conditions_provably_merged(pairing.security_group, security_group_vpc.conditions, subnet_vpc.conditions)
    conditions := _scenario_conditions_provably_merged(name, vpc_conditions, pairing.conditions)
    source_path := scenario_source_path(pairing.security_group, "Properties.VpcId", conditions)
}

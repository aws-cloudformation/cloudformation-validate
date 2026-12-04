package resources

import rego.v1

# The security groups a launch template names in each reachable deployment.
_launch_template_security_group_scenarios(name) := {security_group |
    security_group_ids := input.resources[name].properties.LaunchTemplateData.SecurityGroupIds
    is_array(security_group_ids)
    some index, _ in security_group_ids
    some security_group in _referenced_resource_scenarios(
        name,
        sprintf("Properties.LaunchTemplateData.SecurityGroupIds.%d", [index]),
        "AWS::EC2::SecurityGroup",
    )
}

# The network interface subnets a launch template names in each reachable
# deployment.
_launch_template_subnet_scenarios(name) := {subnet |
    network_interfaces := input.resources[name].properties.LaunchTemplateData.NetworkInterfaces
    is_array(network_interfaces)
    some index, _ in network_interfaces
    some subnet in _referenced_resource_scenarios(
        name,
        sprintf("Properties.LaunchTemplateData.NetworkInterfaces.%d.SubnetId", [index]),
        "AWS::EC2::Subnet",
    )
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
violation contains make_diag_at_source_conditional("E3714", "ERROR", security_group.value,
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
    some security_group in _launch_template_security_group_scenarios(name)
    some subnet in _launch_template_subnet_scenarios(name)
    membership_conditions := _scenario_conditions_provably_merged(name, security_group.conditions, subnet.conditions)
    some security_group_vpc in _vpc_reference_scenarios(security_group.value)
    some subnet_vpc in _vpc_reference_scenarios(subnet.value)
    security_group_vpc.kind == subnet_vpc.kind
    security_group_vpc.name != subnet_vpc.name
    vpc_conditions := _scenario_conditions_provably_merged(security_group.value, security_group_vpc.conditions, subnet_vpc.conditions)
    conditions := _scenario_conditions_provably_merged(name, vpc_conditions, membership_conditions)
    source_path := scenario_source_path(security_group.value, "Properties.VpcId", conditions)
}

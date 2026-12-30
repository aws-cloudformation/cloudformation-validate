package resources

import rego.v1

_ecs_containers_path := "Properties.ContainerDefinitions"

# A container omitted by NoValue cannot satisfy the requirement. Omitting
# Essential on a present container gives it the ECS default of true.
_ecs_container_nonessential(_, _, container, _) if container == null

_ecs_container_nonessential(name, index, container, conditions) if {
    container.Essential in {false, "false", "False"}
    not scenario_uses_unresolved_parameter(name, sprintf("%s.%d.Essential", [_ecs_containers_path, index]), conditions)
}

violation contains make_diag_at_source_conditional("E3042", "ERROR", name,
    _ecs_containers_path, scenario_source_path(name, _ecs_containers_path, conditions),
    "At least one essential container is required", "", conditions,
) if {
    cfn_rule_active("E3042")
    some name in resources_of_type("AWS::ECS::TaskDefinition")
    some scenario in list_scenarios_projected(name, _ecs_containers_path, "Essential")
    containers := scenario.value
    is_array(containers)
    conditions := _resource_scenario_provable_conditions(name, scenario.conditions)
    every index, container in containers {
        _ecs_container_nonessential(name, index, container, conditions)
    }
}

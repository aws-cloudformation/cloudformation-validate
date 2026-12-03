package resources

import rego.v1

# The deployments in which a service launches on Fargate.
_fargate_service_scenarios(name) := {launch_type.conditions |
    some launch_type in _literal_string_scenarios(name, "Properties.LaunchType")
    launch_type.value == "FARGATE"
}

# A service launched on Fargate runs its task definition's containers on Fargate,
# which supports only some log drivers. Every reachable deployment that runs an
# unsupported log driver on Fargate is reported.
violation contains make_diag_at_source_conditional("E3713", "ERROR", task_definition,
    log_driver_path,
    source_path,
    sprintf("Log driver '%s' is not supported for services with the FARGATE launch type", [log_driver.value]),
    _fargate_log_driver_fix,
    conditions,
) if {
    cfn_rule_active("E3713")
    some name in resources_of_type("AWS::ECS::Service")
    some service_conditions in _fargate_service_scenarios(name)
    some task_definition_reference in _referenced_resource_scenarios(name, "Properties.TaskDefinition", "AWS::ECS::TaskDefinition")
    task_definition := task_definition_reference.value
    containers := input.resources[task_definition].properties.ContainerDefinitions
    is_array(containers)
    some container_index, _ in containers
    log_driver_path := sprintf("Properties.ContainerDefinitions.%d.LogConfiguration.LogDriver", [container_index])
    some log_driver in _literal_string_scenarios(task_definition, log_driver_path)
    not log_driver.value in data.fargate_supported_log_drivers
    service_and_task_conditions := _scenario_conditions_provably_merged(task_definition, service_conditions, task_definition_reference.conditions)
    conditions := _scenario_conditions_provably_merged(task_definition, log_driver.conditions, service_and_task_conditions)
    source_path := scenario_source_path(task_definition, log_driver_path, conditions)
}

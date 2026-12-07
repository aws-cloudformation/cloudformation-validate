package resources

import rego.v1

# The capacity providers ECS manages itself; a strategy that names one runs the
# service's tasks on Fargate.
_fargate_capacity_providers := {"FARGATE", "FARGATE_SPOT"}

# The deployments in which a service launches on Fargate: those that select the
# FARGATE launch type and those whose capacity provider strategy names the FARGATE
# or FARGATE_SPOT capacity provider. The cluster's default capacity provider
# strategy, which applies when the service sets neither, is not consulted.
_fargate_service_scenarios(name) := launch_type_scenarios | capacity_provider_scenarios if {
    launch_type_scenarios := {launch_type.conditions |
        some launch_type in _literal_string_scenarios(name, "Properties.LaunchType")
        launch_type.value == "FARGATE"
    }
    capacity_provider_scenarios := {conditions |
        some strategy in _list_item_scenarios(name, "Properties.CapacityProviderStrategy")
        some provider in _literal_string_scenarios(name, sprintf("%s.CapacityProvider", [strategy.path]))
        provider.value in _fargate_capacity_providers
        conditions := _scenario_conditions_provably_merged(name, strategy.conditions, provider.conditions)
    }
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
    some container in _list_item_scenarios(task_definition, "Properties.ContainerDefinitions")
    log_driver_path := sprintf("%s.LogConfiguration.LogDriver", [container.path])
    some log_driver in _literal_string_scenarios(task_definition, log_driver_path)
    not log_driver.value in data.fargate_supported_log_drivers
    container_conditions := _scenario_conditions_provably_merged(task_definition, container.conditions, log_driver.conditions)
    service_and_task_conditions := _scenario_conditions_provably_merged(task_definition, service_conditions, task_definition_reference.conditions)
    conditions := _scenario_conditions_provably_merged(task_definition, container_conditions, service_and_task_conditions)
    source_path := scenario_source_path(task_definition, log_driver_path, conditions)
}

package resources

import rego.v1

# The capacity providers ECS manages itself; a strategy that names one runs the
# service's tasks on Fargate.
_fargate_capacity_providers := {"FARGATE", "FARGATE_SPOT"}

# The deployments in which a service launches on Fargate: those that select the
# FARGATE launch type and those whose capacity provider strategy places tasks on
# the FARGATE or FARGATE_SPOT capacity provider. The cluster's default capacity
# provider strategy, which applies when the service sets neither, is not consulted.
_fargate_service_scenarios(name) := launch_type_scenarios | capacity_provider_scenarios if {
    launch_type_scenarios := {launch_type.conditions |
        some launch_type in _literal_string_scenarios(name, "Properties.LaunchType")
        launch_type.value == "FARGATE"
    }
    capacity_provider_scenarios := {conditions |
        some entry in _list_item_scenarios(name, "Properties.CapacityProviderStrategy")
        some provider in _literal_string_scenarios(name, sprintf("%s.CapacityProvider", [entry.path]))
        provider.value in _fargate_capacity_providers
        provider_conditions := _scenario_conditions_provably_merged(name, entry.conditions, provider.conditions)
        some conditions in _strategy_entry_placement_scenarios(name, entry, provider_conditions)
    }
}

# The deployments among `conditions` in which ECS places tasks on the capacity
# provider strategy `entry`: those where a literal base above zero is satisfied
# first, those where a literal weight above zero receives the remaining tasks, and
# those where every other entry of the same authored list is removed with
# AWS::NoValue, since ECS does not document how a strategy whose only provider has
# weight and base zero behaves and the lone entry then carries every task the
# service runs. A count omitted defaults to zero, and a count unknown before
# deployment proves nothing, so neither places tasks on its own.
_strategy_entry_placement_scenarios(name, entry, conditions) := lone_scenarios | based_scenarios | weighted_scenarios if {
    sibling_paths := {other.path |
        some other in _list_item_scenarios(name, "Properties.CapacityProviderStrategy")
        other.path != entry.path
        other.conditions == entry.conditions
    }
    lone_scenarios := {scenario | some scenario in joint_absence_scenarios(name, sibling_paths, conditions)}
    based_scenarios := _strategy_entry_positive_count_scenarios(name, sprintf("%s.Base", [entry.path]), conditions)
    weighted_scenarios := _strategy_entry_positive_count_scenarios(name, sprintf("%s.Weight", [entry.path]), conditions)
}

# The deployments among `conditions` in which the capacity provider strategy entry
# authors a literal task count (Weight or Base) above zero at `path`.
_strategy_entry_positive_count_scenarios(name, path, conditions) := {merged |
    some authored in _literal_value_scenarios(name, path)
    coerce_to_integer(authored.value) > 0
    merged := _scenario_conditions_provably_merged(name, conditions, authored.conditions)
}

# A service launched on Fargate runs its task definition's containers on Fargate,
# which supports only some log drivers. Every reachable deployment that runs an
# unsupported log driver on Fargate is reported.
violation contains make_diag_at_source_conditional("E3713", "ERROR", task_definition,
    log_driver_path,
    source_path,
    sprintf("Log driver '%s' is not supported for tasks that run on Fargate", [log_driver.value]),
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

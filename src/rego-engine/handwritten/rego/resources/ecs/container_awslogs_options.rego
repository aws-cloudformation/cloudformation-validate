package resources

import rego.v1

# The awslogs driver ships container logs to a CloudWatch Logs group in a region,
# so ECS rejects a container that selects it without naming both in its options.
_awslogs_required_options := {"awslogs-group", "awslogs-region"}

# The value at `path` in each provably reachable deployment that satisfies
# `conditions`, with every nested Fn::If expanded and references rendered as
# marker objects, so a scalar read from it was authored as one. Only the
# conditions that select this value join `conditions`, so sibling values never
# multiply the scenarios.
_rendered_value_scenarios(name, path, conditions) := {scenario |
    some candidate in rendered_scenarios(name, path)
    joined := _scenario_conditions_provably_merged(name, conditions, candidate.conditions)
    scenario := {"value": candidate.value, "conditions": joined}
}

# Each container that selects the awslogs driver literally, with its rendered log
# configuration, in each provably reachable deployment of the task definition.
_awslogs_container_scenarios(name) := {scenario |
    some container in _list_item_scenarios(name, "Properties.ContainerDefinitions")
    log_configuration_path := sprintf("%s.LogConfiguration", [container.path])
    some candidate in _rendered_value_scenarios(name, log_configuration_path, container.conditions)
    is_object(candidate.value)
    object.get(candidate.value, "LogDriver", null) == "awslogs"
    _is_authored_literal(name, sprintf("%s.LogDriver", [log_configuration_path]), candidate.conditions)
    scenario := {"path": log_configuration_path, "log_configuration": candidate.value, "conditions": candidate.conditions}
}

violation contains make_diag_at_source_conditional("E3046", "ERROR", name,
    scenario.path,
    source_path,
    "'Options' is a required property when LogDriver is 'awslogs'",
    "Add Options with awslogs-group and awslogs-region",
    scenario.conditions,
) if {
    cfn_rule_active("E3046")
    some name in resources_of_type("AWS::ECS::TaskDefinition")
    some scenario in _awslogs_container_scenarios(name)
    object.get(scenario.log_configuration, "Options", null) == null
    source_path := scenario_source_path(name, scenario.path, scenario.conditions)
}

violation contains make_diag_at_source_conditional("E3046", "ERROR", name,
    options_path,
    source_path,
    sprintf("'%s' is a required property when LogDriver is 'awslogs'", [option_name]),
    sprintf("Add the %s option", [option_name]),
    scenario.conditions,
) if {
    cfn_rule_active("E3046")
    some name in resources_of_type("AWS::ECS::TaskDefinition")
    some scenario in _awslogs_container_scenarios(name)
    options := object.get(scenario.log_configuration, "Options", null)
    is_object(options)
    some option_name in _awslogs_required_options
    object.get(options, option_name, null) == null
    options_path := sprintf("%s.Options", [scenario.path])
    source_path := scenario_source_path(name, options_path, scenario.conditions)
}

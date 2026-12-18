package resources

import rego.v1

violation contains make_diag_at_source_conditional("E3044", "ERROR", scenario.name,
    "Properties.SchedulingStrategy",
    scenario.source_path,
    "DAEMON scheduling strategy is not supported with FARGATE, CODE_DEPLOY, or EXTERNAL",
    "Use REPLICA scheduling strategy",
    scenario.conditions,
) if {
    cfn_rule_active("E3044")
    some scenario in _ecs_daemon_scheduling_scenarios
}

_ecs_daemon_scheduling_scenarios contains scenario if {
    some name in resources_of_type("AWS::ECS::Service")
    some scheduling in resolve_scenarios(name, "Properties.SchedulingStrategy")
    scheduling.value == "DAEMON"
    some trigger_conditions in _ecs_replica_scheduling_required_scenarios(name)
    conditions := _scenario_conditions_provably_merged(name, scheduling.conditions, trigger_conditions)
    source_path := scenario_source_path(name, "Properties.SchedulingStrategy", conditions)
    scenario := {
        "name": name,
        "conditions": conditions,
        "source_path": source_path,
    }
}

_ecs_replica_scheduling_required_scenarios(name) := launch_conditions | controller_conditions if {
    launch_conditions := {conditions |
        some launch_type in resolve_scenarios(name, "Properties.LaunchType")
        launch_type.value == "FARGATE"
        conditions := launch_type.conditions
    }
    controller_conditions := {conditions |
        some controller_type in resolve_scenarios(name, "Properties.DeploymentController.Type")
        controller_type.value in {"CODE_DEPLOY", "EXTERNAL"}
        conditions := controller_type.conditions
    }
}

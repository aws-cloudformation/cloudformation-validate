package resources

import rego.v1

# The capacity providers ECS manages itself; a strategy that names one runs the
# service's tasks on Fargate.
_fargate_capacity_providers := {"FARGATE", "FARGATE_SPOT"}

# The deployments in which a service launches on Fargate: those that select the
# FARGATE launch type, those whose capacity provider strategy places tasks on the
# FARGATE or FARGATE_SPOT capacity provider, and those that set neither and so
# place tasks with the default strategy of their cluster.
_fargate_service_scenarios(name, default_fargate_scenarios_by_cluster) := (launch_type_scenarios | capacity_provider_scenarios) | cluster_default_scenarios if {
    launch_type_scenarios := {launch_type.conditions |
        some launch_type in _literal_string_scenarios(name, "Properties.LaunchType")
        launch_type.value == "FARGATE"
    }
    capacity_provider_scenarios := _fargate_strategy_placement_scenarios(name, "Properties.CapacityProviderStrategy")
    cluster_default_scenarios := _cluster_default_fargate_placement_scenarios(name, default_fargate_scenarios_by_cluster)
}

# The deployments in which the capacity provider strategy at `path` of the
# resource places tasks on the FARGATE or FARGATE_SPOT capacity provider. ECS
# rejects a strategy whose providers all have a weight of zero, so a strategy
# places tasks only in the deployments where some entry has a literal weight above
# zero; within those, a Fargate entry places tasks through its own literal base or
# weight above zero.
_fargate_strategy_placement_scenarios(name, path) := placements if {
    entries := _list_item_scenarios(name, path)
    weighted_scenarios := {weighted |
        some entry in entries
        weight_path := sprintf("%s.Weight", [entry.path])
        some weighted in _strategy_entry_positive_count_scenarios(name, weight_path, entry.conditions)
    }
    placing_strategy_scenarios := _least_constrained_scenarios(weighted_scenarios)
    placements := {conditions |
        some entry in entries
        some provider in _literal_string_scenarios(name, sprintf("%s.CapacityProvider", [entry.path]))
        provider.value in _fargate_capacity_providers
        provider_conditions := _scenario_conditions_provably_merged(name, entry.conditions, provider.conditions)
        some fargate_conditions in _strategy_entry_placement_scenarios(name, entry, provider_conditions)
        some conditions in _placing_strategy_conditions(name, fargate_conditions, placing_strategy_scenarios)
    }
}

# A Fargate entry's deployment already places tasks when it selects a positive
# weight; otherwise it places tasks only together with a deployment that does.
_placing_strategy_conditions(_, fargate_conditions, placing_strategy_scenarios) := {fargate_conditions} if {
    _scenario_assumes_any(fargate_conditions, placing_strategy_scenarios)
}

_placing_strategy_conditions(name, fargate_conditions, placing_strategy_scenarios) := merged_scenarios if {
    not _scenario_assumes_any(fargate_conditions, placing_strategy_scenarios)
    merged_scenarios := {conditions |
        some placing in placing_strategy_scenarios
        conditions := _scenario_conditions_provably_merged(name, fargate_conditions, placing)
    }
}

_scenario_assumes_any(scenario, assumed_scenarios) if {
    some assumed in assumed_scenarios
    _scenario_assumes(scenario, assumed)
}

# Whether every condition value `assumed` fixes is also fixed by `scenario`, so
# each deployment `scenario` selects is one `assumed` selects too.
_scenario_assumes(scenario, assumed) if {
    every condition, value in assumed {
        object.get(scenario, condition, null) == value
    }
}

# The scenarios that no less constrained scenario among them already selects, so
# a deployment is not repeated under a narrower assignment.
_least_constrained_scenarios(scenarios) := {candidate |
    some candidate in scenarios
    not _has_less_constrained_scenario(candidate, scenarios)
}

_has_less_constrained_scenario(candidate, scenarios) if {
    some other in scenarios
    count(other) < count(candidate)
    _scenario_assumes(candidate, other)
}

# The deployments among `conditions` in which ECS places tasks on the capacity
# provider strategy `entry` of a strategy that places tasks at all: those where a
# literal base above zero is satisfied first and those where a literal weight
# above zero receives the remaining tasks. A count omitted defaults to zero, and a
# count unknown before deployment proves nothing, so neither places tasks on its
# own.
_strategy_entry_placement_scenarios(name, entry, conditions) := based_scenarios | weighted_scenarios if {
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

# The deployments in which a service that sets neither a launch type nor a
# non-empty capacity provider strategy runs in a cluster of this template whose
# default capacity provider strategy places tasks on Fargate. A service in the
# default cluster or in a cluster from outside the template has a default strategy
# unknown before deployment and is not judged.
_cluster_default_fargate_placement_scenarios(name, default_fargate_scenarios_by_cluster) := scenarios if {
    unset_placement_scenarios := _service_unset_placement_scenarios(name)
    scenarios := {conditions |
        some unset in unset_placement_scenarios
        some cluster in _referenced_resource_scenarios(name, "Properties.Cluster", "AWS::ECS::Cluster")
        service_conditions := _scenario_conditions_provably_merged(name, unset, cluster.conditions)
        default_fargate_scenarios := default_fargate_scenarios_by_cluster[cluster.value]
        some default_conditions in default_fargate_scenarios
        conditions := _merge_service_default_conditions(name, service_conditions, default_conditions)
    }
}

_merge_service_default_conditions(_, service_conditions, default_conditions) := default_conditions if {
    count(service_conditions) == 0
}

_merge_service_default_conditions(_, service_conditions, default_conditions) := service_conditions if {
    count(service_conditions) > 0
    count(default_conditions) == 0
}

_merge_service_default_conditions(name, service_conditions, default_conditions) := conditions if {
    count(service_conditions) > 0
    count(default_conditions) > 0
    conditions := _scenario_conditions_provably_merged(name, service_conditions, default_conditions)
}

# The deployments in which the service sets no launch type and no capacity
# provider strategy, or an empty one, and so uses its cluster's default strategy.
# A value supplied by a parameter or intrinsic function may set either, so such a
# deployment is left out.
_service_unset_placement_scenarios(name) := scenarios if {
    empty_strategy_scenarios := {alternative.conditions |
        some alternative in outer_scenarios(name, "Properties.CapacityProviderStrategy")
        is_array(alternative.value)
        count(alternative.value) == 0
    }
    absent_strategy_scenarios := {absence | some absence in property_absence_scenarios(name, "CapacityProviderStrategy")}
    strategy_absences := absent_strategy_scenarios | empty_strategy_scenarios
    scenarios := {conditions |
        some launch_type_absence in property_absence_scenarios(name, "LaunchType")
        some strategy_absence in strategy_absences
        conditions := _scenario_conditions_provably_merged(name, launch_type_absence, strategy_absence)
    }
}

# The declared clusters that a service can use while its launch type and capacity
# provider strategy are both unset.
_default_using_clusters := {cluster |
    some service in resources_of_type("AWS::ECS::Service")
    some unset in _service_unset_placement_scenarios(service)
    some referenced in _referenced_resource_scenarios(service, "Properties.Cluster", "AWS::ECS::Cluster")
    service_conditions := _scenario_conditions_provably_merged(service, unset, referenced.conditions)
    cluster := referenced.value
}

# Compute each usable cluster's default Fargate deployments once for the rule
# evaluation.
_default_fargate_scenarios_by_cluster := {cluster: scenarios |
    some cluster in _default_using_clusters
    default_sources := _default_strategy_sources(cluster)
    scenarios := {source_conditions |
        some source in default_sources
        some placement in _fargate_strategy_placement_scenarios(source.value, "Properties.DefaultCapacityProviderStrategy")
        source_conditions := _scenario_conditions_provably_merged(source.value, placement, source.conditions)
    }
}

_ecs_cluster_association_clusters(association) := _referenced_resource_scenarios(association, "Properties.Cluster", "AWS::ECS::Cluster")

# The deployments in which the capacity provider association leaves the default
# strategy of the cluster alone: it names another cluster of this template, or its
# own condition keeps it out of the deployment. An association that names another
# cluster in every deployment it reaches spares the cluster in all of them, so no
# condition is assumed.
_association_sparing_scenarios(association, cluster) := {{}} if {
    _association_always_names_another_cluster(association, cluster)
}

_association_sparing_scenarios(association, cluster) := named_other | undeployed if {
    not _association_always_names_another_cluster(association, cluster)
    named_other := {named.conditions |
        some named in _ecs_cluster_association_clusters(association)
        named.value != cluster
    }
    undeployed := {{condition: false} |
        condition := object.get(input.resources[association], "condition", null)
        is_string(condition)
        condition != ""
    }
}

_association_always_names_another_cluster(association, cluster) if {
    reachable_scenarios := {conditions |
        some candidate in outer_scenarios(association, "Properties.Cluster")
        conditions := _resource_scenario_provable_conditions(association, candidate.conditions)
    }
    named_other_scenarios := {named.conditions |
        some named in _ecs_cluster_association_clusters(association)
        named.value != cluster
    }
    reachable_scenarios == named_other_scenarios
}

# The deployments of `name` in which no capacity provider association other than
# `excluded` redefines the default strategy of the cluster. Undefined when those
# deployments are too many to combine.
_default_kept_scenarios(name, cluster, excluded) := provably_reachable_scenario_product(name, choices) if {
    choices := [sparing |
        some association in resources_of_type("AWS::ECS::ClusterCapacityProviderAssociations")
        association != excluded
        sparing := [scenario | some scenario in _association_sparing_scenarios(association, cluster)]
    ]
}

# The resources whose DefaultCapacityProviderStrategy is the default strategy of
# the cluster, with the deployments in which each applies: the cluster itself
# where no capacity provider association can redefine it, or an association in the
# deployments where it names the cluster, the cluster sets no default and no other
# association can redefine it. An association that names a cluster this template
# cannot attribute may name any cluster, so in those deployments which strategy
# applies is unknown and there is none. When the deployments no association
# redefines the default are too many to combine, which strategy applies is
# unknown in all of them and the cluster has no source.
_default_strategy_sources(cluster) := sources if {
    has_property(cluster, "DefaultCapacityProviderStrategy")
    sources := {source |
        some conditions in _default_kept_scenarios(cluster, cluster, null)
        source := {"value": cluster, "conditions": conditions}
    }
}

_default_strategy_sources(cluster) := sources if {
    not has_property(cluster, "DefaultCapacityProviderStrategy")
    naming_associations := {association |
        some association in resources_of_type("AWS::ECS::ClusterCapacityProviderAssociations")
        some named in _ecs_cluster_association_clusters(association)
        named.value == cluster
    }
    kept_by_association := {association: kept_scenarios |
        some association in naming_associations
        kept_scenarios := _default_kept_scenarios(association, cluster, association)
    }
    count(kept_by_association) == count(naming_associations)
    sources := {source |
        some association, kept_scenarios in kept_by_association
        some named in _ecs_cluster_association_clusters(association)
        named.value == cluster
        some kept in kept_scenarios
        conditions := _scenario_conditions_provably_merged(association, named.conditions, kept)
        source := {"value": association, "conditions": conditions}
    }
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
    default_fargate_scenarios_by_cluster := _default_fargate_scenarios_by_cluster
    some name in resources_of_type("AWS::ECS::Service")
    some service_conditions in _fargate_service_scenarios(name, default_fargate_scenarios_by_cluster)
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

package resources

import rego.v1

# Event sources Lambda reads as a stream, from a position the mapping names.
_stream_event_source_services := {"dynamodb", "kafka", "kinesis"}

# The service field of an ARN; a value that is not an ARN names no service.
_arn_service(arn) := fields[2] if {
    fields := split(arn, ":")
    count(fields) > 2
    fields[0] == "arn"
    startswith(fields[1], "aws")
}

# The service of each literally authored event source ARN, with the deployments
# that select it. A referenced resource's ARN is not known before deployment, so
# its service is not judged.
_event_source_service_scenarios(name) := {scenario |
    some arn in _literal_string_scenarios(name, "Properties.EventSourceArn")
    scenario := {"value": _arn_service(arn.value), "conditions": arn.conditions}
}

# The deployments in which the property at `path` is authored with a value. A
# value supplied by a parameter or intrinsic function still specifies the
# property, so only AWS::NoValue and an omitted property count as absent.
_property_presence_scenarios(name, property_name) := {conditions |
    some candidate in properties_scenarios(name, [property_name])
    object.get(candidate.properties, property_name, null) != null
    conditions := _resource_scenario_provable_conditions(name, candidate.conditions)
}

_nested_property_presence_scenarios(name, property_name, nested_property_name) := {conditions |
    some candidate in properties_scenarios(name, [property_name])
    property := object.get(candidate.properties, property_name, {})
    object.get(property, nested_property_name, null) != null
    conditions := _resource_scenario_provable_conditions(name, candidate.conditions)
}

# Lambda reads a Kinesis stream, DynamoDB stream or Kafka topic from a position
# the mapping names, so a mapping onto one of them is rejected without
# StartingPosition.
violation contains make_diag_at_source_conditional("E3633", "ERROR", name,
    "Properties",
    source_path,
    "'StartingPosition' is a required property",
    "Set StartingPosition to TRIM_HORIZON, LATEST or AT_TIMESTAMP",
    conditions,
) if {
    cfn_rule_active("E3633")
    some name in resources_of_type("AWS::Lambda::EventSourceMapping")
    some source in _event_source_service_scenarios(name)
    source.value in _stream_event_source_services
    some absence in property_absence_scenarios(name, "StartingPosition")
    conditions := _scenario_conditions_provably_merged(name, source.conditions, absence)
    source_path := scenario_source_path(name, "Properties", conditions)
}

# An SQS queue has no stream position, so Lambda rejects a mapping onto a queue
# that sets StartingPosition.
violation contains make_diag_at_source_conditional("E3634", "ERROR", name,
    "Properties.StartingPosition",
    source_path,
    "Additional properties are not allowed ('StartingPosition')",
    "Remove StartingPosition",
    conditions,
) if {
    cfn_rule_active("E3634")
    some name in resources_of_type("AWS::Lambda::EventSourceMapping")
    some source in _event_source_service_scenarios(name)
    source.value == "sqs"
    some presence in _property_presence_scenarios(name, "StartingPosition")
    conditions := _scenario_conditions_provably_merged(name, source.conditions, presence)
    source_path := scenario_source_path(name, "Properties.StartingPosition", conditions)
}

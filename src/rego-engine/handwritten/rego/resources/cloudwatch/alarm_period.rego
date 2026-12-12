package resources

import rego.v1

# The alarm periods CloudWatch accepts below one minute; every longer period must
# be a whole number of minutes.
_alarm_sub_minute_periods := {10, 20, 30}

_alarm_minute_seconds := 60

_is_valid_alarm_period(period_seconds) if period_seconds in _alarm_sub_minute_periods

_is_valid_alarm_period(period_seconds) if {
    period_seconds >= _alarm_minute_seconds
    period_seconds % _alarm_minute_seconds == 0
}

# CloudWatch evaluates an alarm over periods of 10, 20, 30 or 60 seconds or a
# whole number of minutes and rejects any other period.
violation contains make_diag_at_source_conditional("E3615", "ERROR", name,
    "Properties.Period",
    source_path,
    sprintf("%v is not one of [10, 20, 30, 60] or a multiple of 60", [period_seconds]),
    "Set Period to 10, 20, 30, 60 or a multiple of 60 seconds",
    period.conditions,
) if {
    cfn_rule_active("E3615")
    some name in resources_of_type("AWS::CloudWatch::Alarm")
    some period in _literal_value_scenarios(name, "Properties.Period")
    period_seconds := coerce_to_integer(period.value)
    not _is_valid_alarm_period(period_seconds)
    source_path := scenario_source_path(name, "Properties.Period", period.conditions)
}

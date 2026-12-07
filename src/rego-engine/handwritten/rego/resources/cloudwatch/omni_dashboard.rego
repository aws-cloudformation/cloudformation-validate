package resources

import rego.v1

_omni_dashboard_type := "AWS::CloudWatch::OmniDashboard"

_omni_dashboard_body_path := "Properties.Body"

_omni_dashboard_panels_member := "panels"

_omni_dashboard_body_invalid_json_message := "Body is not valid JSON"

_omni_dashboard_body_shape_message := "Body must be a JSON object whose only top-level member is a 'panels' array"

_omni_dashboard_body_fix := "Set Body to a JSON object with a single top-level 'panels' array, such as {\"panels\": []}"

# A Body supplied by a parameter, an intrinsic or a condition is only known at
# deployment, so only an unconditional literal string is judged.
_omni_dashboard_literal_bodies(name) := {scenario.value |
    not is_from_parameter(name, _omni_dashboard_body_path)
    not is_from_intrinsic(name, _omni_dashboard_body_path)
    some scenario in resolve_scenarios(name, _omni_dashboard_body_path)
    count(scenario.conditions) == 0
    is_string(scenario.value)
}

# Only the top-level shape is checked; panel definitions are left to the
# service, which changes them often.
_omni_dashboard_has_panels_only(document) if {
    is_object(document)
    object.keys(document) == {_omni_dashboard_panels_member}
    is_array(document[_omni_dashboard_panels_member])
}

violation contains make_diag_full("E9021", "ERROR", name,
    _omni_dashboard_body_path,
    _omni_dashboard_body_invalid_json_message,
    _omni_dashboard_body_fix,
    "") if {
    cfn_rule_active("E9021")
    some name in resources_of_type(_omni_dashboard_type)
    some body in _omni_dashboard_literal_bodies(name)
    not json.is_valid(body)
}

violation contains make_diag_full("E9021", "ERROR", name,
    _omni_dashboard_body_path,
    _omni_dashboard_body_shape_message,
    _omni_dashboard_body_fix,
    "") if {
    cfn_rule_active("E9021")
    some name in resources_of_type(_omni_dashboard_type)
    some body in _omni_dashboard_literal_bodies(name)
    json.is_valid(body)
    not _omni_dashboard_has_panels_only(json.unmarshal(body))
}

package resources

import rego.v1

_omni_dashboard_type := "AWS::CloudWatch::OmniDashboard"

_omni_dashboard_body_path := "Properties.Body"

_omni_dashboard_panels_member := "panels"

_omni_dashboard_body_invalid_json_message := "Body is not valid JSON"

_omni_dashboard_body_shape_message := "Body must be a JSON object whose only top-level member is a 'panels' array"

_omni_dashboard_body_fix := "Set Body to a JSON object with a single top-level 'panels' array, such as {\"panels\": []}"

# Each Body CloudFormation can deploy, with the conditions under which it is
# deployed, including the resource's own Condition. A Body that still depends
# on a parameter or a pseudo parameter is only known at deployment.
_omni_dashboard_bodies contains body if {
    some name in resources_of_type(_omni_dashboard_type)
    some scenario in resolve_scenarios(name, _omni_dashboard_body_path)
    is_string(scenario.value)
    conditions := _scenario_conditions_provably_merged(name, {}, scenario.conditions)
    not scenario_uses_unresolved_parameter(name, _omni_dashboard_body_path, conditions)
    not scenario_uses_pseudo_parameter(name, _omni_dashboard_body_path, conditions)
    body := {
        "name": name,
        "text": scenario.value,
        "conditions": conditions,
        "source_path": scenario_source_path(name, _omni_dashboard_body_path, conditions),
    }
}

# Only the top-level shape is checked; panel definitions are left to the
# service, which changes them often.
_omni_dashboard_has_panels_only(top_level) if {
    top_level.kind == "object"
    top_level.members == {_omni_dashboard_panels_member: "array"}
}

violation contains make_diag_at_source_conditional("E9024", "ERROR", body.name,
    _omni_dashboard_body_path,
    body.source_path,
    _omni_dashboard_body_invalid_json_message,
    _omni_dashboard_body_fix,
    body.conditions,
) if {
    cfn_rule_active("E9024")
    some body in _omni_dashboard_bodies
    json_top_level(body.text) == null
}

violation contains make_diag_at_source_conditional("E9024", "ERROR", body.name,
    _omni_dashboard_body_path,
    body.source_path,
    _omni_dashboard_body_shape_message,
    _omni_dashboard_body_fix,
    body.conditions,
) if {
    cfn_rule_active("E9024")
    some body in _omni_dashboard_bodies
    top_level := json_top_level(body.text)
    top_level != null
    not _omni_dashboard_has_panels_only(top_level)
}

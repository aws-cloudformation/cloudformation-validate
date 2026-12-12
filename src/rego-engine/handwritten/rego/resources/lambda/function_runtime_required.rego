package resources

import rego.v1

# Inline ZipFile code carries no package that could name its runtime, so Lambda
# rejects a function deployed from it without Runtime.
violation contains make_diag_at_source_conditional("E3678", "ERROR", name,
    "Properties",
    source_path,
    "'Runtime' is a required property",
    "Add Runtime",
    conditions,
) if {
    cfn_rule_active("E3678")
    some name in resources_of_type("AWS::Lambda::Function")
    some zip_file in _nested_property_presence_scenarios(name, "Code", "ZipFile")
    some absence in property_absence_scenarios(name, "Runtime")
    conditions := _scenario_conditions_provably_merged(name, zip_file, absence)
    source_path := scenario_source_path(name, "Properties", conditions)
}

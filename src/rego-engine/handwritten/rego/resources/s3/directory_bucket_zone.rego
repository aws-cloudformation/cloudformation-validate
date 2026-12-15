package resources

import rego.v1

# A directory bucket name ends in --<zone id>--x-s3, and S3 rejects a bucket
# whose name names a different zone than LocationName.
_s3express_bucket_name_zone(bucket_name) := zone if {
    is_string(bucket_name)
    endswith(bucket_name, "--x-s3")
    name_parts := split(trim_suffix(bucket_name, "--x-s3"), "--")
    count(name_parts) > 1
    zone := name_parts[count(name_parts) - 1]
    zone != ""
}

_s3express_zone_values(name, path) := {value_scenario |
    some scenario in resolve_scenarios(name, path)
    not scenario_uses_unresolved_parameter(name, path, scenario.conditions)
    is_string(scenario.value)
    value_scenario := {"value": scenario.value, "conditions": scenario.conditions}
}

violation contains make_diag_at_source_conditional("E9029", "ERROR", name,
    "Properties.LocationName",
    source_path,
    sprintf("BucketName names zone %s but LocationName is %s", [zone, location.value]),
    sprintf("Set LocationName to %s or change the zone in BucketName to %s", [zone, location.value]),
    conditions,
) if {
    cfn_rule_active("E9029")
    some name in resources_of_type("AWS::S3Express::DirectoryBucket")
    some bucket_name in _s3express_zone_values(name, "Properties.BucketName")
    zone := _s3express_bucket_name_zone(bucket_name.value)
    some location in _s3express_zone_values(name, "Properties.LocationName")
    location.value != zone
    conditions := _scenario_conditions_provably_merged(name, bucket_name.conditions, location.conditions)
    source_path := scenario_source_path(name, "Properties.LocationName", conditions)
}

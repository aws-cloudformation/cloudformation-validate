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

# An access point for a directory bucket is named <base>--<zone id>--xa-s3 and
# must be in the bucket's zone.
_s3express_access_point_name_zone(access_point_name) := zone if {
    is_string(access_point_name)
    endswith(access_point_name, "--xa-s3")
    name_parts := split(trim_suffix(access_point_name, "--xa-s3"), "--")
    count(name_parts) > 1
    zone := name_parts[count(name_parts) - 1]
    zone != ""
}

# The bucket's zone: the LocationName of a directory bucket in this template,
# or the zone in a literal directory bucket name.
_s3express_access_point_bucket_zones(name) := referenced_zones | literal_zones if {
    referenced_zones := {bucket_zone |
        bucket := follow_ref(name, "Properties.Bucket")
        bucket in resources_of_type("AWS::S3Express::DirectoryBucket")
        some location in _s3express_zone_values(bucket, "Properties.LocationName")
        bucket_zone := {"bucket": bucket, "zone": location.value, "conditions": location.conditions}
    }
    literal_zones := {bucket_zone |
        not follow_ref(name, "Properties.Bucket")
        some bucket_name in _s3express_zone_values(name, "Properties.Bucket")
        zone := _s3express_bucket_name_zone(bucket_name.value)
        bucket_zone := {"bucket": bucket_name.value, "zone": zone, "conditions": bucket_name.conditions}
    }
}

violation contains make_diag_at_source_conditional("E9033", "ERROR", name,
    "Properties.Name",
    source_path,
    sprintf("Access point Name names zone %s but bucket '%s' is in zone %s; S3 creates an access point only in its bucket's zone", [zone, bucket_zone.bucket, bucket_zone.zone]),
    sprintf("Change the zone in Name to %s", [bucket_zone.zone]),
    conditions,
) if {
    cfn_rule_active("E9033")
    some name in resources_of_type("AWS::S3Express::AccessPoint")
    some access_point_name in _s3express_zone_values(name, "Properties.Name")
    zone := _s3express_access_point_name_zone(access_point_name.value)
    some bucket_zone in _s3express_access_point_bucket_zones(name)
    bucket_zone.zone != zone
    conditions := _scenario_conditions_provably_merged(name, access_point_name.conditions, bucket_zone.conditions)
    source_path := scenario_source_path(name, "Properties.Name", conditions)
}

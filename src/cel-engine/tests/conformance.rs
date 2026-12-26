#[cfg(test)]
mod tests {
    use cel_engine::CelEngine;
    use schema_validator::SchemaValidator;
    use std::sync::LazyLock;
    use validation_engine::{EngineConfig, ValidateConfig, ValidationEngine, validate_bytes};

    static SV: LazyLock<SchemaValidator> = LazyLock::new(SchemaValidator::default);

    fn validate(template: &str) -> Vec<String> {
        let engine = CelEngine::new(EngineConfig::default()).unwrap();
        let report = validate_bytes(&engine, &SV, template.as_bytes(), ValidateConfig::default()).unwrap();
        let mut ids: Vec<String> = report.diagnostics.iter().map(|d| d.rule_id.clone()).collect();
        ids.sort();
        ids
    }

    fn validate_file(path: &str) -> Vec<String> {
        let full = format!("../resources/templates/{}", path);
        let bytes = std::fs::read(&full).unwrap_or_else(|e| panic!("Failed to read {}: {}", full, e));
        let engine = CelEngine::new(EngineConfig::default()).unwrap();
        let report = validate_bytes(&engine, &SV, &bytes, ValidateConfig::default()).unwrap();
        let mut ids: Vec<String> = report.diagnostics.iter().map(|d| d.rule_id.clone()).collect();
        ids.sort();
        ids
    }

    #[test]
    fn cel_engine_constructs_with_default_config() {
        let engine = CelEngine::new(EngineConfig::default()).unwrap();
        assert_eq!(engine.engine_name(), "cel");
        let rules = engine.list_rules();
        assert!(!rules.is_empty(), "Engine should have registered rules");
    }

    #[test]
    fn minimal_template_produces_no_structure_errors() {
        let ids = validate(
            r#"
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  MyBucket:
    Type: AWS::S3::Bucket
"#,
        );
        assert!(!ids.iter().any(|id| id.starts_with("F0")), "No structure (fatal) errors expected, got: {:?}", ids);
    }

    #[test]
    fn bad_format_version_triggers_f0002() {
        let ids = validate(
            r#"
AWSTemplateFormatVersion: '2010-09-10'
Resources:
  MyBucket:
    Type: AWS::S3::Bucket
"#,
        );
        assert!(ids.contains(&"F0002".to_string()), "Expected F0002 for bad format version, got: {:?}", ids);
    }

    #[test]
    fn nonexistent_ref_triggers_ref_error() {
        let ids = validate(
            r#"
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  MyBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Ref NonExistent
"#,
        );
        // A Ref to a completely unknown target is recorded as an invalid ref and
        // surfaced as a "Ref/GetAtt target must exist" diagnostic.
        assert!(ids.contains(&"F1020".to_string()), "Expected F1020 for Ref to unknown target, got: {:?}", ids);
    }

    #[test]
    fn list_rules_includes_all_expected_rule_ids() {
        let engine = CelEngine::new(EngineConfig::default()).unwrap();
        let rules = engine.list_rules();
        assert!(!rules.is_empty());
        assert!(rules.iter().any(|r| r.id == "F0001"));
        assert!(rules.iter().any(|r| r.id == "F3012"));
        assert!(rules.iter().any(|r| r.id == "W9008"));
    }

    #[test]
    fn well_formed_template_with_encryption_no_structure_errors() {
        let ids = validate(
            r#"
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  MyBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketEncryption:
        ServerSideEncryptionConfiguration:
          - ServerSideEncryptionByDefault:
              SSEAlgorithm: AES256
"#,
        );
        assert!(!ids.iter().any(|id| id.starts_with("F0")), "No structure (fatal) errors expected, got: {:?}", ids);
    }

    #[test]
    fn empty_s3_lifecycle_object_size_ranges_trigger_e9015_once_per_rule() {
        let ids = validate_file("bad/E9015_s3_lifecycle_empty_object_size_range.yaml");
        let size_range_findings = ids.iter().filter(|rule_id| rule_id.as_str() == "E9015").count();
        assert_eq!(size_range_findings, 5, "Expected one E9015 per empty size range, got: {ids:?}");
    }

    #[test]
    fn non_empty_single_and_deployment_s3_lifecycle_object_sizes_do_not_trigger_e9015() {
        let ids = validate_file("good/E9015_s3_lifecycle_object_size_ranges.yaml");
        assert!(!ids.contains(&"E9015".to_string()), "Expected no E9015, got: {ids:?}");
    }

    #[test]
    fn out_of_order_s3_lifecycle_transitions_trigger_e9016_once_per_pair() {
        let ids = validate_file("bad/E9016_s3_lifecycle_transition_out_of_order.yaml");
        let order_findings = ids.iter().filter(|rule_id| rule_id.as_str() == "E9016").count();
        assert_eq!(order_findings, 15, "Expected one E9016 per out-of-order scenario pair, got: {ids:?}");
        assert!(!ids.contains(&"E9017".to_string()), "Out-of-order pairs are not duration gaps, got: {ids:?}");
    }

    #[test]
    fn short_s3_lifecycle_storage_durations_trigger_e9017_once_per_pair() {
        let ids = validate_file("bad/E9017_s3_lifecycle_transition_minimum_storage_duration.yaml");
        let duration_findings = ids.iter().filter(|rule_id| rule_id.as_str() == "E9017").count();
        assert_eq!(duration_findings, 16, "Expected one E9017 per short scenario gap, got: {ids:?}");
        assert!(!ids.contains(&"E9016".to_string()), "Ascending pairs are in order, got: {ids:?}");
    }

    #[test]
    fn ordered_and_parameter_s3_lifecycle_transitions_do_not_trigger_e9016_or_e9017() {
        let ids = validate_file("good/E9016_s3_lifecycle_transition_order.yaml");
        assert!(!ids.iter().any(|rule_id| rule_id == "E9016" || rule_id == "E9017"), "got: {ids:?}");
    }

    #[test]
    fn empty_s3_storage_lens_group_ranges_trigger_e9018_once_each() {
        let ids = validate_file("bad/E9018_s3_storage_lens_group_empty_ranges.yaml");
        let findings = ids.iter().filter(|rule_id| rule_id.as_str() == "E9018").count();
        assert_eq!(findings, 7, "Expected one E9018 per empty range, got: {ids:?}");
    }

    #[test]
    fn valid_s3_storage_lens_group_ranges_do_not_trigger_e9018() {
        let ids = validate_file("good/E9018_s3_storage_lens_group_ranges.yaml");
        assert!(!ids.contains(&"E9018".to_string()), "Expected no E9018, got: {ids:?}");
    }

    #[test]
    fn s3_intelligent_tiering_deep_archive_not_after_archive_trigger_e9019_once_each() {
        let ids = validate_file("bad/E9019_s3_intelligent_tiering_deep_archive_not_after_archive.yaml");
        let findings = ids.iter().filter(|rule_id| rule_id.as_str() == "E9019").count();
        assert_eq!(findings, 6, "Expected one E9019 per misordered tier pair, got: {ids:?}");
    }

    #[test]
    fn valid_s3_intelligent_tiering_order_do_not_trigger_e9019() {
        let ids = validate_file("good/E9019_s3_intelligent_tiering_order.yaml");
        assert!(!ids.contains(&"E9019".to_string()), "Expected no E9019, got: {ids:?}");
    }

    #[test]
    fn s3_replication_destinations_without_versioning_trigger_e9020_once_each() {
        let ids = validate_file("bad/E9020_s3_replication_destination_without_versioning.yaml");
        let findings = ids.iter().filter(|rule_id| rule_id.as_str() == "E9020").count();
        assert_eq!(findings, 8, "Expected one E9020 per unversioned destination, got: {ids:?}");
    }

    #[test]
    fn duplicate_s3_lifecycle_transition_storage_classes_trigger_e9021_once_each() {
        let ids = validate_file("bad/E9021_E9023_s3_lifecycle_duplicates.yaml");
        let findings = ids.iter().filter(|rule_id| rule_id.as_str() == "E9021").count();
        assert_eq!(findings, 7, "Expected one E9021 per repeated storage class scenario, got: {ids:?}");
    }

    #[test]
    fn distinct_s3_lifecycle_transition_storage_classes_do_not_trigger_e9021() {
        let ids = validate_file("good/E9021_E9023_s3_lifecycle_duplicates.yaml");
        assert!(!ids.contains(&"E9021".to_string()), "Expected no E9021, got: {ids:?}");
    }

    #[test]
    fn duplicate_s3_lifecycle_tag_filter_keys_trigger_e9022_once_each() {
        let ids = validate_file("bad/E9021_E9023_s3_lifecycle_duplicates.yaml");
        let findings = ids.iter().filter(|rule_id| rule_id.as_str() == "E9022").count();
        assert_eq!(findings, 2, "Expected one E9022 per repeated tag filter key, got: {ids:?}");
    }

    #[test]
    fn distinct_s3_lifecycle_tag_filter_keys_do_not_trigger_e9022() {
        let ids = validate_file("good/E9021_E9023_s3_lifecycle_duplicates.yaml");
        assert!(!ids.contains(&"E9022".to_string()), "Expected no E9022, got: {ids:?}");
    }

    #[test]
    fn duplicate_s3_lifecycle_rule_ids_trigger_e9023_once_per_later_rule_scenario() {
        let ids = validate_file("bad/E9021_E9023_s3_lifecycle_duplicates.yaml");
        let findings = ids.iter().filter(|rule_id| rule_id.as_str() == "E9023").count();
        assert_eq!(findings, 7, "Expected one E9023 per later duplicate rule scenario, got: {ids:?}");
    }

    #[test]
    fn unique_s3_lifecycle_rule_ids_do_not_trigger_e9023() {
        let ids = validate_file("good/E9021_E9023_s3_lifecycle_duplicates.yaml");
        assert!(!ids.contains(&"E9023".to_string()), "Expected no E9023, got: {ids:?}");
    }

    #[test]
    fn duplicate_s3_intelligent_tiering_access_tiers_trigger_e9034_once_each() {
        let ids = validate_file("bad/E9025_E9034_s3_configuration_duplicates.yaml");
        let findings = ids.iter().filter(|rule_id| rule_id.as_str() == "E9034").count();
        assert_eq!(findings, 4, "Expected one E9034 per repeated access tier scenario, got: {ids:?}");
    }

    #[test]
    fn distinct_s3_intelligent_tiering_access_tiers_do_not_trigger_e9034() {
        let ids = validate_file("good/E9025_E9034_s3_configuration_duplicates.yaml");
        assert!(!ids.contains(&"E9034".to_string()), "Expected no E9034, got: {ids:?}");
    }

    #[test]
    fn duplicate_s3_replication_rule_priorities_trigger_e9025_once_per_later_rule_scenario() {
        let ids = validate_file("bad/E9025_E9034_s3_configuration_duplicates.yaml");
        let findings = ids.iter().filter(|rule_id| rule_id.as_str() == "E9025").count();
        assert_eq!(findings, 4, "Expected one E9025 per later duplicate priority scenario, got: {ids:?}");
    }

    #[test]
    fn s3_lifecycle_expiration_dates_on_or_before_a_transition_date_trigger_e9026() {
        let ids = validate_file("bad/E9026_E9029_s3_configuration_overlaps.yaml");
        let findings = ids.iter().filter(|rule_id| rule_id.as_str() == "E9026").count();
        assert_eq!(findings, 3, "Expected one E9026 per expiration date scenario before a transition, got: {ids:?}");
    }

    #[test]
    fn s3_lifecycle_expiration_dates_after_every_transition_date_do_not_trigger_e9026() {
        let ids = validate_file("good/E9026_E9029_s3_configuration_overlaps.yaml");
        assert!(!ids.contains(&"E9026".to_string()), "Expected no E9026, got: {ids:?}");
    }

    #[test]
    fn overlapping_s3_v1_replication_prefixes_trigger_e9027() {
        let ids = validate_file("bad/E9026_E9029_s3_configuration_overlaps.yaml");
        let findings = ids.iter().filter(|rule_id| rule_id.as_str() == "E9027").count();
        assert_eq!(findings, 2, "Expected one E9027 per later overlapping prefix scenario, got: {ids:?}");
    }

    #[test]
    fn disjoint_or_prioritized_s3_replication_prefixes_do_not_trigger_e9027() {
        let ids = validate_file("good/E9026_E9029_s3_configuration_overlaps.yaml");
        assert!(!ids.contains(&"E9027".to_string()), "Expected no E9027, got: {ids:?}");
    }

    #[test]
    fn overlapping_s3_notification_filters_trigger_e9028() {
        let ids = validate_file("bad/E9026_E9029_s3_configuration_overlaps.yaml");
        let findings = ids.iter().filter(|rule_id| rule_id.as_str() == "E9028").count();
        assert_eq!(findings, 3, "Expected one E9028 per later overlapping configuration scenario, got: {ids:?}");
    }

    #[test]
    fn separated_s3_notification_filters_do_not_trigger_e9028() {
        let ids = validate_file("good/E9026_E9029_s3_configuration_overlaps.yaml");
        assert!(!ids.contains(&"E9028".to_string()), "Expected no E9028, got: {ids:?}");
    }

    #[test]
    fn s3express_bucket_name_zones_that_differ_from_location_name_trigger_e9029() {
        let ids = validate_file("bad/E9026_E9029_s3_configuration_overlaps.yaml");
        let findings = ids.iter().filter(|rule_id| rule_id.as_str() == "E9029").count();
        assert_eq!(findings, 2, "Expected one E9029 per mismatched zone scenario, got: {ids:?}");
    }

    #[test]
    fn s3express_bucket_name_zones_that_match_location_name_do_not_trigger_e9029() {
        let ids = validate_file("good/E9026_E9029_s3_configuration_overlaps.yaml");
        assert!(!ids.contains(&"E9029".to_string()), "Expected no E9029, got: {ids:?}");
    }

    #[test]
    fn s3express_access_points_named_for_another_zone_trigger_e9033() {
        let ids = validate_file("bad/E9033_s3express_access_point_zone.yaml");
        let findings = ids.iter().filter(|rule_id| rule_id.as_str() == "E9033").count();
        assert_eq!(findings, 2, "Expected one E9033 per mismatched zone scenario, got: {ids:?}");
    }

    #[test]
    fn s3express_access_points_named_for_their_bucket_zone_do_not_trigger_e9033() {
        let ids = validate_file("good/E9033_s3express_access_point_zone.yaml");
        assert!(!ids.contains(&"E9033".to_string()), "Expected no E9033, got: {ids:?}");
    }

    #[test]
    fn unique_s3_replication_rule_priorities_do_not_trigger_e9025() {
        let ids = validate_file("good/E9025_E9034_s3_configuration_duplicates.yaml");
        assert!(!ids.contains(&"E9025".to_string()), "Expected no E9025, got: {ids:?}");
    }

    #[test]
    fn valid_s3_replication_destination_versioning_do_not_trigger_e9020() {
        let ids = validate_file("good/E9020_s3_replication_destination_versioning.yaml");
        assert!(!ids.contains(&"E9020".to_string()), "Expected no E9020, got: {ids:?}");
    }

    #[test]
    fn deployable_omni_dashboard_bodies_without_panels_only_trigger_e9024_once_each() {
        let ids = validate_file("bad/E9024_omni_dashboard_body_shape.yaml");
        let findings = ids.iter().filter(|rule_id| rule_id.as_str() == "E9024").count();
        assert_eq!(findings, 13, "Expected one E9024 per deployable bad body, got: {ids:?}");
    }

    #[test]
    fn valid_omni_dashboard_bodies_do_not_trigger_e9024() {
        let ids = validate_file("good/E9024_omni_dashboard_body_shape.yaml");
        assert!(!ids.contains(&"E9024".to_string()), "Expected no E9024, got: {ids:?}");
    }

    #[test]
    fn invalid_event_patterns_trigger_e9014_once_per_rejected_matcher() {
        let ids = validate_file("bad/E9014_invalid_event_patterns.yaml");
        let event_pattern_findings = ids.iter().filter(|rule_id| rule_id.as_str() == "E9014").count();
        assert_eq!(event_pattern_findings, 34, "Expected one E9014 per rejected pattern shape, got: {ids:?}");
    }

    #[test]
    fn valid_and_unresolved_event_patterns_do_not_trigger_e9014() {
        let ids = validate_file("good/E9014_valid_event_patterns.yaml");
        assert!(!ids.contains(&"E9014".to_string()), "Expected no E9014, got: {ids:?}");
    }

    #[test]
    fn sqs_default_visibility_timeout_below_function_timeout_triggers_e3505() {
        let ids = validate_file("bad/E3505_sqs_default_visibility_timeout.yaml");
        assert!(
            ids.contains(&"E3505".to_string()),
            "A queue at the default visibility timeout must be compared to the function timeout, got: {:?}",
            ids
        );
    }

    #[test]
    fn sqs_default_visibility_timeout_covering_function_timeout_does_not_trigger_e3505() {
        let ids = validate_file("good/E3505_sqs_default_visibility_timeout_covers_function.yaml");
        assert!(!ids.contains(&"E3505".to_string()), "Expected no E3505, got: {:?}", ids);
    }

    #[test]
    fn e3505_conditional_service_defaults_report_every_reachable_timeout_violation() {
        let ids = validate_file("bad/E3505_conditional_service_defaults.yaml");
        let timeout_violations = ids.iter().filter(|rule_id| rule_id.as_str() == "E3505").count();
        assert_eq!(
            timeout_violations, 8,
            "Expected eight distinct conditional/default timeout violations, got: {ids:?}"
        );
    }

    #[test]
    fn unresolved_dynamic_and_covering_timeouts_do_not_trigger_e3505() {
        let ids = validate_file("good/E3505_unresolved_dynamic_and_covering.yaml");
        assert!(!ids.contains(&"E3505".to_string()), "Expected no E3505, got: {ids:?}");
    }

    #[test]
    fn iam_notaction_triggers_w2512() {
        let ids = validate_file("bad/iam_wildcard_all_types.yaml");
        let w2512 = ids.iter().filter(|id| *id == "W2512").count();
        assert!(w2512 >= 1, "Expected at least 1 W2512 (NotAction on User), got {}", w2512);
    }

    #[test]
    fn sagemaker_instance_types_trigger_regional_enum_rules() {
        let ids = validate_file("bad/sagemaker_instance_types.yaml");
        for rule in ["E3640", "E3642", "E3643", "E3644"] {
            assert!(
                ids.contains(&rule.to_string()),
                "Expected {rule} for invalid SageMaker instance type, got {ids:?}"
            );
        }
    }

    #[test]
    fn opensearch_invalid_instance_type_triggers_e3653() {
        let ids = validate_file("bad/opensearch_instance_type.yaml");
        assert_eq!(
            ids.iter().filter(|id| *id == "E3653").count(),
            1,
            "Expected exactly one E3653 (only the invalid domain), got {ids:?}"
        );
    }
}

#[cfg(test)]
mod nested_schema_tests {
    use cel_engine::CelEngine;
    use schema_validator::SchemaValidator;
    use std::sync::LazyLock;
    use validation_engine::{EngineConfig, ValidateConfig, validate_bytes};

    static SV2: LazyLock<SchemaValidator> = LazyLock::new(SchemaValidator::default);

    fn diags(template: &str) -> Vec<(String, String)> {
        let engine = CelEngine::new(EngineConfig::default()).unwrap();
        let report = validate_bytes(&engine, &SV2, template.as_bytes(), ValidateConfig::default()).unwrap();
        report.diagnostics.iter().map(|d| (d.rule_id.clone(), d.message.clone())).collect()
    }

    fn rule_ids(template: &str) -> Vec<String> {
        diags(template).into_iter().map(|(id, _)| id).collect()
    }

    #[test]
    fn e3012_catches_string_where_integer_expected_in_sg_ingress() {
        let ids = rule_ids(
            r#"
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  SG:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: test
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: '443'
          ToPort: '443'
          CidrIp: 0.0.0.0/0
"#,
        );
        let w3012_count = ids.iter().filter(|id| *id == "W9003").count();
        assert!(
            w3012_count >= 2,
            "Expected W9003 coercion warnings for string '443' on FromPort and ToPort, got {} W9003s in {:?}",
            w3012_count,
            ids
        );
        let f3012_count = ids.iter().filter(|id| *id == "F3012").count();
        assert_eq!(f3012_count, 0, "String '443' should be coerced, not rejected - got {} F3012s", f3012_count);
    }

    #[test]
    fn e3012_accepts_native_integer_in_sg_ingress() {
        let ds = diags(
            r#"
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  SG:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: test
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 443
          ToPort: 443
          CidrIp: 0.0.0.0/0
"#,
        );
        let f3012_port =
            ds.iter().any(|(id, msg)| id == "F3012" && (msg.contains("FromPort") || msg.contains("ToPort")));
        assert!(!f3012_port, "Native integers should not trigger F3012 for FromPort/ToPort, got: {:?}", ds);
    }

    #[test]
    fn e3012_catches_string_where_boolean_expected() {
        let ids = rule_ids(
            r#"
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  ASG:
    Type: AWS::AutoScaling::AutoScalingGroup
    Properties:
      MinSize: '1'
      MaxSize: '1'
      LaunchConfigurationName: lc
      Tags:
        - Key: Name
          Value: test
          PropagateAtLaunch: 'true'
"#,
        );
        let has_w3012 = ids.iter().any(|id| id == "W9003");
        assert!(has_w3012, "Expected W9003 coercion warning for string 'true' on PropagateAtLaunch, got: {:?}", ids);
        let has_f3012 = ids.iter().any(|id| id == "F3012");
        assert!(!has_f3012, "String 'true' should be coerced, not rejected - got F3012 in: {:?}", ids);
    }

    #[test]
    fn e3020_catches_mutually_exclusive_properties() {
        let ds = diags(
            r#"
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Subnet:
    Type: AWS::EC2::Subnet
    Properties:
      VpcId: vpc-123
      AvailabilityZone: us-east-1a
      AvailabilityZoneId: use1-az1
      CidrBlock: 10.0.0.0/24
"#,
        );
        let f3020_count = ds.iter().filter(|(id, _)| id == "F3020").count();
        assert!(
            f3020_count >= 2,
            "Expected F3020 for AvailabilityZone + AvailabilityZoneId, got {} F3020s in {:?}",
            f3020_count,
            ds
        );
    }
}

#[cfg(test)]
mod guard_tests {
    use cel_engine::CelEngine;
    use rules::{FilterConfig, RuleFilterConfig, RuleOrigin, Severity};
    use schema_validator::SchemaValidator;
    use std::sync::LazyLock;
    use validation_engine::guard::resolve_guard_config;
    use validation_engine::{EngineConfig, ExternalRuleSource, ValidateConfig, ValidationEngine, validate_bytes};

    static SV: LazyLock<SchemaValidator> = LazyLock::new(SchemaValidator::default);

    const GUARD_S3_VERSIONING: &str = r#"
rule s3_versioning_check {
    AWS::S3::Bucket {
        Properties.VersioningConfiguration.Status == "Enabled"
            <<S3 bucket must have versioning enabled>>
    }
}
"#;

    const VERSIONED_AND_UNVERSIONED_BUCKETS: &[u8] = b"AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Versioned:
    Type: AWS::S3::Bucket
    Properties:
      VersioningConfiguration:
        Status: Enabled
  Suspended:
    Type: AWS::S3::Bucket
    Properties:
      VersioningConfiguration:
        Status: Suspended
  Unconfigured:
    Type: AWS::S3::Bucket
";

    fn versioning_engine() -> CelEngine {
        CelEngine::new(EngineConfig {
            guard_rules: vec![ExternalRuleSource {
                name: "s3_versioning.guard".into(),
                content: GUARD_S3_VERSIONING.into(),
            }],
            ..Default::default()
        })
        .expect("engine with a Guard rule builds")
    }

    #[test]
    fn guard_rule_fires_only_on_non_compliant_buckets_with_metadata_and_location() {
        let engine = versioning_engine();
        let report =
            validate_bytes(&engine, &SV, VERSIONED_AND_UNVERSIONED_BUCKETS, ValidateConfig::default()).unwrap();

        let mut failing: Vec<(&str, &str)> = report
            .diagnostics
            .iter()
            .filter(|d| d.rule_id == "s3_versioning_check")
            .map(|d| (d.resource_logical_id().unwrap_or_default(), d.property_path.as_deref().unwrap_or_default()))
            .collect();
        failing.sort();
        assert_eq!(
            failing,
            vec![("Suspended", "Properties.VersioningConfiguration.Status"), ("Unconfigured", "")],
            "the versioned bucket passes; the other two fail at the deepest node the check reached"
        );
        for d in report.diagnostics.iter().filter(|d| d.rule_id == "s3_versioning_check") {
            assert_eq!(d.severity, Severity::Error);
            assert_eq!(d.source, RuleOrigin::Guard);
            assert_eq!(d.category.as_deref(), Some("guard:s3_versioning"));
            assert_eq!(d.message, "S3 bucket must have versioning enabled");
            assert!(d.location.is_some(), "a Guard finding on a resource carries a source span");
        }

        let rules = engine.list_rules();
        let guard_rule = rules.iter().find(|r| r.id == "s3_versioning_check").expect("Guard rule is listed");
        assert_eq!(guard_rule.category.as_deref(), Some("guard:s3_versioning"));
        assert_eq!(guard_rule.description, "S3 bucket must have versioning enabled");
        assert_eq!(guard_rule.origin, RuleOrigin::Guard);
    }

    #[test]
    fn guard_rule_pack_loads_every_file_from_directory() {
        let guard_rules = resolve_guard_config(&["../guard-translator/tests/fixtures/pack".into()])
            .expect("the pack directory resolves to its .guard files");
        let engine = CelEngine::new(EngineConfig { guard_rules, ..Default::default() }).expect("pack loads");

        let mut guard_categories: Vec<String> = engine
            .list_rules()
            .into_iter()
            .filter(|r| r.origin == RuleOrigin::Guard)
            .filter_map(|r| r.category)
            .collect();
        guard_categories.sort();
        guard_categories.dedup();
        assert_eq!(guard_categories, vec!["guard:elb_https", "guard:s3_versioning"]);
    }

    #[test]
    fn guard_rule_excluded_by_category_filter() {
        let engine = versioning_engine();
        let unfiltered =
            validate_bytes(&engine, &SV, VERSIONED_AND_UNVERSIONED_BUCKETS, ValidateConfig::default()).unwrap();
        assert!(
            unfiltered.diagnostics.iter().any(|d| d.rule_id == "s3_versioning_check"),
            "sanity: the Guard rule fires before the category filter is applied"
        );

        let validate_config = ValidateConfig {
            filters: FilterConfig::new(
                RuleFilterConfig::default(),
                RuleFilterConfig { categories: vec!["guard:s3_versioning".into()], ..Default::default() },
            ),
            ..Default::default()
        };
        let report = validate_bytes(&engine, &SV, VERSIONED_AND_UNVERSIONED_BUCKETS, validate_config).unwrap();
        assert!(
            !report.diagnostics.iter().any(|d| d.rule_id == "s3_versioning_check"),
            "Guard rule should be filtered out by category exclusion"
        );
    }

    #[test]
    fn guard_syntax_error_fails_engine_construction_naming_the_file() {
        let error = CelEngine::new(EngineConfig {
            guard_rules: vec![ExternalRuleSource { name: "broken.guard".into(), content: "rule { nope".into() }],
            ..Default::default()
        })
        .err()
        .expect("a Guard syntax error must fail construction")
        .to_string();
        assert!(error.contains("broken.guard"), "got: {error}");
    }
}

// These tests cover this engine's own rule catalogue and consistency; broader
// end-to-end behaviour is verified at the integration layer.

#[cfg(test)]
mod consistency_tests {
    use cel_engine::CelEngine;
    use validation_engine::{EngineConfig, ValidationEngine};

    #[test]
    fn list_rules_covers_all_expected_categories() {
        let engine = CelEngine::new(EngineConfig::default()).unwrap();
        let rules = engine.list_rules();
        let categories: std::collections::HashSet<&str> =
            rules.iter().map(|r| r.category.as_deref().unwrap_or("")).collect();
        for expected in [
            "Structure",
            "Intrinsic Function",
            "Parameter",
            "Reference",
            "Resource",
            "Security",
            "Best Practice",
            "Deprecation",
            "Schema",
        ] {
            assert!(categories.contains(expected), "list_rules missing category '{}', got: {:?}", expected, categories);
        }
    }
}

#[cfg(test)]
mod rule_category_tests {
    use cel_engine::CelEngine;
    use schema_validator::SchemaValidator;
    use std::sync::LazyLock;
    use validation_engine::{EngineConfig, ValidateConfig, validate_bytes};

    static SV: LazyLock<SchemaValidator> = LazyLock::new(SchemaValidator::default);

    fn validate(template: &str) -> Vec<String> {
        let engine = CelEngine::new(EngineConfig::default()).unwrap();
        let report = validate_bytes(&engine, &SV, template.as_bytes(), ValidateConfig::default()).unwrap();
        let mut ids: Vec<String> = report.diagnostics.iter().map(|d| d.rule_id.clone()).collect();
        ids.sort();
        ids
    }

    fn validate_file(path: &str) -> Vec<String> {
        let full = format!("../resources/templates/{}", path);
        let bytes = std::fs::read(&full).unwrap_or_else(|e| panic!("Failed to read {}: {}", full, e));
        let engine = CelEngine::new(EngineConfig::default()).unwrap();
        let report = validate_bytes(&engine, &SV, &bytes, ValidateConfig::default()).unwrap();
        let mut ids: Vec<String> = report.diagnostics.iter().map(|d| d.rule_id.clone()).collect();
        ids.sort();
        ids
    }

    fn has_rule(ids: &[String], rule: &str) -> bool {
        ids.iter().any(|id| id == rule)
    }

    #[test]
    fn structure_bad_format_version() {
        let ids = validate_file("bad/templates/base.yaml");
        assert!(has_rule(&ids, "F0002"), "Expected E0002, got: {:?}", ids);
    }

    #[test]
    fn structure_duplicate_keys() {
        let ids = validate_file("bad/duplicate.json");
        assert!(has_rule(&ids, "F0000"), "Expected E0000 for duplicate keys, got: {:?}", ids);
    }

    #[test]
    fn structure_not_cloudformation() {
        let ids = validate_file("bad/not_cloudformation.yaml");
        assert!(has_rule(&ids, "F0001") || has_rule(&ids, "F0000"), "Expected structure error, got: {:?}", ids);
    }

    #[test]
    fn structure_good_minimal_no_errors() {
        let ids = validate_file("good/minimal.yaml");
        let structure_errors: Vec<_> = ids.iter().filter(|id| id.starts_with("F0")).collect();
        assert!(structure_errors.is_empty(), "No structure (fatal) errors expected, got: {:?}", structure_errors);
    }

    #[test]
    fn intrinsics_bad_ref() {
        let ids = validate_file("bad/refs.yaml");
        // Refs to unknown targets are recorded as invalid refs and surfaced as the
        // invalid-reference diagnostic. Fn::Sub variables resolve through the same
        // path but are not recorded as invalid refs, so they do not trigger it here.
        assert!(has_rule(&ids, "F1020"), "Expected F1020 for refs to unknown targets, got: {:?}", ids);
    }

    #[test]
    fn intrinsics_bad_findinmap() {
        let ids = validate_file("bad/findinmap_bad.yaml");
        assert!(has_rule(&ids, "F1012"), "Expected E1012 for FindInMap error, got: {:?}", ids);
    }

    #[test]
    fn intrinsics_bad_select() {
        let ids = validate_file("bad/functions_select.yaml");
        // Malformed Select shapes (non-integer index, wrong arity, non-array
        // value) are errors under the Select rule.
        let select_errors = ids.iter().filter(|id| *id == "E1017").count();
        assert!(select_errors >= 3, "Expected E1017 Select shape errors, got: {:?}", ids);
    }

    #[test]
    fn intrinsics_select_integer_string_index_is_not_warned() {
        // CloudFormation coerces a numeric string index ("0", "1"), so the
        // Select type warning must not fire on it.
        let ids = validate_file("good/functions/select_string_index.yaml");
        assert!(!ids.iter().any(|id| id == "W1102"), "W1102 must not fire on an integer-string index, got: {:?}", ids);
    }

    #[test]
    fn intrinsics_bad_sub_needed() {
        let ids = validate_file("bad/sub_needed.yaml");
        assert!(has_rule(&ids, "E1029"), "Expected E1029 for Sub needed, got: {:?}", ids);
    }

    #[test]
    fn intrinsics_good_ref_no_errors() {
        let ids = validate_file("good/functions/ref.yaml");
        let ref_errors: Vec<_> = ids.iter().filter(|id| id.starts_with("F10")).collect();
        assert!(ref_errors.is_empty(), "No ref errors expected, got: {:?}", ref_errors);
    }

    #[test]
    fn references_circular_dependency() {
        let ids = validate_file("bad/resources_circular_dependency.yaml");
        assert!(has_rule(&ids, "F3004"), "Expected E3004 for circular dependency, got: {:?}", ids);
    }

    #[test]
    fn references_circular_dependency_dependson() {
        let ids = validate_file("bad/resources_circular_dependency_dependson.yaml");
        assert!(has_rule(&ids, "F3004"), "Expected E3004 for DependsOn circular, got: {:?}", ids);
    }

    #[test]
    fn best_practices_deletion_policy() {
        let ids = validate_file("bad/resources_deletionpolicy.yaml");
        let has_deletion = ids.iter().any(|id| id == "I3011" || id == "W3011");
        assert!(has_deletion, "Expected deletion policy warning, got: {:?}", ids);
    }

    #[test]
    fn best_practices_hardcoded_arn() {
        let ids = validate_file("bad/hard_coded_arn_properties.yaml");
        assert!(has_rule(&ids, "I3042"), "Expected I3042 for hardcoded ARN, got: {:?}", ids);
    }

    #[test]
    fn best_practices_previous_gen_instance() {
        let ids = validate_file("bad/previous_gen_instance.yaml");
        assert!(has_rule(&ids, "I3100"), "Expected I3100 for previous gen instance, got: {:?}", ids);
    }

    #[test]
    fn best_practices_good_deletion_policies_has_expected_warnings() {
        // This template has resources with DeletionPolicy set, but some still
        // trigger retention-period rules for resources that need retention period config.
        let ids = validate_file("good/deletion_policies.yaml");
        assert!(!ids.iter().any(|id| id.starts_with("E") || id.starts_with("F")), "No errors expected, got: {:?}", ids);
    }

    #[test]
    fn resources_fargate_bad_cpu_memory() {
        let ids = validate_file("bad/fargate_bad_cpu_memory.yaml");
        assert!(has_rule(&ids, "E3047"), "Expected E3047 for Fargate CPU/memory, got: {:?}", ids);
    }

    #[test]
    fn resources_sg_bad_port_range() {
        let ids = validate_file("bad/sg_bad_port_range.yaml");
        assert!(has_rule(&ids, "E9002"), "Expected E9002 for bad port range, got: {:?}", ids);
    }

    #[test]
    fn resources_sqs_fifo_no_suffix() {
        let ids = validate_file("bad/sqs_fifo_no_suffix.yaml");
        assert!(has_rule(&ids, "E3501") || has_rule(&ids, "E2504"), "Expected SQS FIFO error, got: {:?}", ids);
    }

    #[test]
    fn resources_stepfunctions_bad_start_at() {
        let ids = validate_file("bad/stepfunctions_bad_start_at.yaml");
        assert!(has_rule(&ids, "E3601"), "Expected E3601 for StepFunctions StartAt, got: {:?}", ids);
    }

    #[test]
    fn resources_lambda_zip_no_handler() {
        let ids = validate_file("bad/lambda_zip_no_handler.yaml");
        assert!(has_rule(&ids, "W2533"), "Expected W2533 for Lambda zip no handler, got: {:?}", ids);
    }

    #[test]
    fn resources_good_ecs_fargate_valid() {
        let ids = validate_file("good/ecs_fargate_valid.yaml");
        assert!(!has_rule(&ids, "E3042"), "No E3042 expected for valid Fargate, got: {:?}", ids);
    }

    #[test]
    fn conditions_undefined_condition() {
        let ids = validate_file("bad/undefined_condition.yaml");
        assert!(has_rule(&ids, "E8002"), "Expected condition error, got: {:?}", ids);
    }

    #[test]
    fn conditions_equals_wrong_arity() {
        let ids = validate_file("bad/equals_wrong_arity.yaml");
        assert!(has_rule(&ids, "E8003") || has_rule(&ids, "W8001"), "Expected Equals arity error, got: {:?}", ids);
    }

    #[test]
    fn conditions_good_no_errors() {
        let ids = validate_file("good/conditions.yaml");
        let cond_errors: Vec<_> = ids.iter().filter(|id| id.starts_with("F8")).collect();
        assert!(cond_errors.is_empty(), "No condition errors expected, got: {:?}", cond_errors);
    }

    #[test]
    fn generated_rules_deprecated_type() {
        let ids = validate_file("bad/deprecated_type.yaml");
        assert!(has_rule(&ids, "W9009"), "Expected W9009 for deprecated type, got: {:?}", ids);
    }

    #[test]
    fn generated_rules_unknown_properties() {
        let ids = validate_file("bad/unknown_properties.yaml");
        assert!(has_rule(&ids, "F3002"), "Expected F3002 for unknown property, got: {:?}", ids);
    }

    #[test]
    fn generated_rules_unique_items() {
        let ids = validate_file("bad/unique_items.yaml");
        assert!(has_rule(&ids, "W9007"), "Expected unique items error, got: {:?}", ids);
    }

    #[test]
    fn good_generic_no_errors() {
        let ids = validate_file("good/generic.yaml");
        let errors: Vec<_> = ids.iter().filter(|id| id.starts_with("E") || id.starts_with("F")).collect();
        assert!(errors.is_empty(), "No errors expected for good/generic.yaml, got: {:?}", errors);
    }

    #[test]
    fn good_both_forms_no_errors() {
        let ids = validate_file("good/both_forms.yaml");
        let errors: Vec<_> = ids.iter().filter(|id| id.starts_with("E") || id.starts_with("F")).collect();
        assert!(errors.is_empty(), "No errors expected for good/both_forms.yaml, got: {:?}", errors);
    }

    #[test]
    fn e6101_non_string_getatt_in_output() {
        let ids = validate(
            r#"
Resources:
  CapRes:
    Type: AWS::EC2::CapacityReservation
    Properties:
      AvailabilityZone: us-east-1a
      InstanceCount: 1
      InstanceType: t2.micro
      InstancePlatform: Linux/UNIX
Outputs:
  IntegerOutput:
    Value: !GetAtt CapRes.InstanceCount
  BooleanOutput:
    Value: !GetAtt CapRes.EphemeralStorage
"#,
        );
        let e6101_count = ids.iter().filter(|id| *id == "F6101").count();
        assert!(
            e6101_count >= 2,
            "Expected at least 2 E6101 for integer and boolean GetAtt outputs, got {}: {:?}",
            e6101_count,
            ids
        );
    }

    #[test]
    fn e6101_getatt_types_integration_template() {
        let ids = validate_file("integration/getatt-types.yaml");
        let e6101_count = ids.iter().filter(|id| *id == "F6101").count();
        assert!(e6101_count >= 5, "Expected at least 5 E6101 in getatt-types.yaml, got {}: {:?}", e6101_count, ids);
    }

    #[test]
    fn i3011_sqs_queue_requires_deletion_policy() {
        let ids = validate(
            r#"
Resources:
  MyQueue:
    Type: AWS::SQS::Queue
    Properties:
      QueueName: test-queue
"#,
        );
        assert!(
            ids.contains(&"I3011".to_string()),
            "Expected I3011 for SQS::Queue without DeletionPolicy, got: {:?}",
            ids
        );
    }

    #[test]
    fn i3013_sqs_queue_requires_retention_period() {
        let ids = validate(
            r#"
Resources:
  MyQueue:
    Type: AWS::SQS::Queue
    Properties:
      QueueName: test-queue
"#,
        );
        assert!(
            ids.contains(&"I3013".to_string()),
            "Expected I3013 for SQS::Queue without MessageRetentionPeriod, got: {:?}",
            ids
        );
    }

    #[test]
    fn e1010_invalid_getatt_attribute() {
        let ids = validate(
            r#"
Resources:
  Bucket:
    Type: AWS::S3::Bucket
  Param:
    Type: AWS::SSM::Parameter
    Properties:
      Type: String
      Value: !GetAtt Bucket.NonExistentAttr
"#,
        );
        assert!(ids.contains(&"E9004".to_string()), "Expected E9004 for invalid GetAtt attribute, got: {:?}", ids);
    }

    #[test]
    fn e9004_dotted_attribute_on_object_attribute_is_still_invalid() {
        // A dotted GetAtt whose leading segment is an object/array-typed property
        // (here S3 Bucket `Tags`, an array) is NOT a valid map-member reference:
        // GetAtt cannot index into such an attribute, so CloudFormation rejects it
        // and the engine must still flag it. Only nested-stack / provisioned-product
        // `Outputs.<key>` is an open-ended map member.
        let ids = validate(
            r#"
Resources:
  Bucket:
    Type: AWS::S3::Bucket
  Param:
    Type: AWS::SSM::Parameter
    Properties:
      Type: String
      Value: !GetAtt Bucket.Tags.0
"#,
        );
        assert!(
            ids.contains(&"E9004".to_string()),
            "Expected E9004 for a dotted GetAtt into an object/array attribute, got: {:?}",
            ids
        );
    }

    #[test]
    fn e9004_provisioned_product_outputs_member_is_valid() {
        // A provisioned product exposes `Outputs.<OutputKey>` for any key, so a
        // dotted `Outputs.<key>` must NOT be flagged, while a genuinely invalid
        // attribute on the same type still is.
        let ids = validate(
            r#"
Resources:
  PP:
    Type: AWS::ServiceCatalog::CloudFormationProvisionedProduct
    Properties:
      ProductName: p
      ProvisioningArtifactName: v1
  UseOutput:
    Type: AWS::SNS::Topic
    Properties:
      DisplayName: !GetAtt PP.Outputs.MyKey
"#,
        );
        assert!(
            !ids.contains(&"E9004".to_string()),
            "A provisioned product Outputs.<key> member must not be flagged, got: {:?}",
            ids
        );

        let bad = validate(
            r#"
Resources:
  PP:
    Type: AWS::ServiceCatalog::CloudFormationProvisionedProduct
    Properties:
      ProductName: p
      ProvisioningArtifactName: v1
  UseBad:
    Type: AWS::SNS::Topic
    Properties:
      DisplayName: !GetAtt PP.NotARealAttr
"#,
        );
        assert!(
            bad.contains(&"E9004".to_string()),
            "An invalid provisioned product attribute must still be flagged, got: {:?}",
            bad
        );
    }
}

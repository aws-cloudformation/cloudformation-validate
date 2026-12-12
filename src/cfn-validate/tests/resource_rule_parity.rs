use cel_engine::CelEngine;
use composite_engine::CompositeEngine;
use diagnostics::{Diagnostic, ReportStatus};
use rego_engine::RegoEngine;
use rules::{FilterConfig, RuleFilterConfig, Severity};
use schema_validator::SchemaValidator;
use std::sync::Arc;
use template_model::{PseudoParameterOverrides, SemanticModel};
use validation_engine::{CompositeEngineConfig, EngineConfig, ValidateConfig, ValidationEngine, validate_bytes};

fn selected_findings(engine: &dyn ValidationEngine, template: &str, rule_ids: &[&str]) -> Vec<String> {
    selected_findings_with_config(engine, template, rule_ids, ValidateConfig::default())
}

fn selected_findings_with_config(
    engine: &dyn ValidationEngine,
    template: &str,
    rule_ids: &[&str],
    config: ValidateConfig,
) -> Vec<String> {
    let mut findings: Vec<String> =
        selected_diagnostics_with_config(engine, template, rule_ids, config).iter().map(diagnostic_identity).collect();
    findings.sort();
    findings
}

fn selected_diagnostics_with_config(
    engine: &dyn ValidationEngine,
    template: &str,
    rule_ids: &[&str],
    config: ValidateConfig,
) -> Vec<Diagnostic> {
    let validator = SchemaValidator::default();
    validate_bytes(engine, &validator, template.as_bytes(), config)
        .unwrap()
        .diagnostics
        .into_iter()
        .filter(|diagnostic| rule_ids.contains(&diagnostic.rule_id.as_str()))
        .collect()
}

fn selected_findings_with_spans(engine: &dyn ValidationEngine, template: &str, rule_ids: &[&str]) -> Vec<String> {
    let validator = SchemaValidator::default();
    let report = validate_bytes(engine, &validator, template.as_bytes(), ValidateConfig::default()).unwrap();
    let mut findings: Vec<String> = report
        .diagnostics
        .iter()
        .filter(|diagnostic| rule_ids.contains(&diagnostic.rule_id.as_str()))
        .map(|diagnostic| format!("{}|{:?}", diagnostic_identity(diagnostic), diagnostic.location))
        .collect();
    findings.sort();
    findings
}

/// Each finding as `resource|property path|start line:start column`, sorted.
fn selected_finding_anchors(engine: &dyn ValidationEngine, template: &str, rule_ids: &[&str]) -> Vec<String> {
    let validator = SchemaValidator::default();
    let report = validate_bytes(engine, &validator, template.as_bytes(), ValidateConfig::default()).unwrap();
    let mut anchors: Vec<String> = report
        .diagnostics
        .iter()
        .filter(|diagnostic| rule_ids.contains(&diagnostic.rule_id.as_str()))
        .map(|diagnostic| {
            let location = diagnostic.location.as_ref().expect("every finding must carry a source location");
            format!(
                "{}|{}|{}:{}",
                diagnostic.resource_logical_id().unwrap_or(""),
                diagnostic.property_path.as_deref().unwrap_or(""),
                location.start_line,
                location.start_column
            )
        })
        .collect();
    anchors.sort();
    anchors
}

/// Each finding as `resource|property path|condition=value,...`, sorted; a finding
/// that holds in every deployment renders its scenario as `-`.
fn selected_finding_scenarios(engine: &dyn ValidationEngine, template: &str, rule_ids: &[&str]) -> Vec<String> {
    let mut scenarios: Vec<String> =
        selected_diagnostics_with_config(engine, template, rule_ids, ValidateConfig::default())
            .iter()
            .map(|diagnostic| {
                let mut assignment: Vec<String> = diagnostic
                    .condition_scenario
                    .iter()
                    .flatten()
                    .map(|(condition, value)| format!("{condition}={value}"))
                    .collect();
                assignment.sort();
                format!(
                    "{}|{}|{}",
                    diagnostic.resource_logical_id().unwrap_or(""),
                    diagnostic.property_path.as_deref().unwrap_or(""),
                    if assignment.is_empty() { "-".to_string() } else { assignment.join(",") }
                )
            })
            .collect();
    scenarios.sort();
    scenarios
}

fn diagnostic_identity(diagnostic: &Diagnostic) -> String {
    format!(
        "{}|{:?}|{}|{}|{}|{}",
        diagnostic.rule_id,
        diagnostic.severity,
        diagnostic.resource_logical_id().unwrap_or(""),
        diagnostic.property_path.as_deref().unwrap_or(""),
        diagnostic.message,
        diagnostic.suggested_fix.as_deref().unwrap_or("")
    )
}

fn engines() -> (RegoEngine, CelEngine) {
    (RegoEngine::new(EngineConfig::default()).unwrap(), CelEngine::new(EngineConfig::default()).unwrap())
}

#[test]
fn redundant_substitution_has_identical_intrinsic_path_and_span() {
    let template = "Resources:\n  Instance:\n    Type: AWS::EC2::Instance\n    Metadata:\n      Files:\n        /etc/awslogs/awslogs.conf:\n          content:\n            Fn::Sub: no-vars\n";
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["W1020"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["W1020"]);

    assert_eq!(rego_findings, cel_findings, "redundant substitutions must have identical diagnostics");
    assert_eq!(rego_findings.len(), 1, "expected one redundant substitution: {rego_findings:?}");
    assert!(rego_findings[0].contains("|Instance|Metadata.Files./etc/awslogs/awslogs.conf.content.Fn::Sub|"));
    assert!(rego_findings[0].contains("start_line: 8"), "expected the authored Fn::Sub line: {rego_findings:?}");
}

#[test]
fn only_terminal_module_suffix_is_exempt_from_unknown_aws_type_validation() {
    let template = r#"
Resources:
  ValidModule:
    Type: AWS::S3::Bucket::MODULE
    Properties: {}
  UnknownType:
    Type: AWS::NotAService::NotAResource
    Properties: {}
  ModuleInMiddle:
    Type: AWS::S3::MODULE::Bucket
    Properties: {}
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["F3006"]);
    let cel_findings = selected_findings(&cel, template, &["F3006"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 2, "only unknown non-module types should be rejected: {rego_findings:?}");
    assert!(rego_findings.iter().any(|finding| finding.contains("AWS::NotAService::NotAResource")));
    assert!(rego_findings.iter().any(|finding| finding.contains("AWS::S3::MODULE::Bucket")));
    assert!(rego_findings.iter().all(|finding| !finding.contains("AWS::S3::Bucket::MODULE")));
}

#[test]
fn parameter_type_support_classification_matches_service_behavior() {
    let template = r#"
Parameters:
  Documented:
    Type: AWS::SSM::Parameter::Value<String>
  AcceptedSsm:
    Type: AWS::SSM::Parameter::Value<AWS::FakeService::FakeResource>
  AcceptedSsmList:
    Type: AWS::SSM::Parameter::Value<List<AWS::FakeService::FakeResource>>
  AcceptedList:
    Type: List<AWS::FakeService::FakeResource>
  RejectedTest:
    Type: AWS::SSM::Parameter::Value<Test>
  RejectedBoolean:
    Type: AWS::SSM::Parameter::Value<Boolean>
  RejectedList:
    Type: List<Test>
  Invalid:
    Type: NotAType
Resources: {}
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["F2002", "W2002"]);
    let cel_findings = selected_findings(&cel, template, &["F2002", "W2002"]);

    assert_eq!(rego_findings, cel_findings, "parameter type diagnostics must match across engines");
    assert_eq!(rego_findings.iter().filter(|finding| finding.starts_with("W2002|")).count(), 3);
    assert_eq!(rego_findings.iter().filter(|finding| finding.starts_with("F2002|")).count(), 4);
    for parameter in ["AcceptedSsm", "AcceptedSsmList", "AcceptedList"] {
        assert!(rego_findings.iter().any(|finding| finding.starts_with("W2002|") && finding.contains(parameter)));
    }
    for parameter in ["RejectedTest", "RejectedBoolean", "RejectedList", "Invalid"] {
        assert!(rego_findings.iter().any(|finding| finding.starts_with("F2002|") && finding.contains(parameter)));
    }
    assert!(rego_findings.iter().all(|finding| !finding.contains("Parameter 'Documented'")));
}

#[test]
fn unsupported_lifecycle_attributes_have_identical_authored_paths() {
    let template = r#"
Resources:
  UnsupportedBucket:
    Type: AWS::S3::Bucket
    CreationPolicy:
      ResourceSignal:
        Count: 1
    UpdatePolicy:
      AutoScalingRollingUpdate:
        MinInstancesInService: 1
  UnsupportedTopic:
    Type: AWS::SNS::Topic
    CreationPolicy:
      ResourceSignal:
        Count: 1
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3016", "E3055"]);
    let cel_findings = selected_findings(&cel, template, &["E3016", "E3055"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 3, "each unsupported lifecycle attribute should be reported: {rego_findings:?}");
    assert!(rego_findings.iter().any(|finding| finding.contains("|UnsupportedBucket|CreationPolicy|")));
    assert!(rego_findings.iter().any(|finding| finding.contains("|UnsupportedBucket|UpdatePolicy|")));
    assert!(rego_findings.iter().any(|finding| finding.contains("|UnsupportedTopic|CreationPolicy|")));
}

#[test]
fn statically_removed_update_policy_is_not_reported() {
    let template = r#"
Conditions:
  Never: !Equals [always, never]
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    UpdatePolicy: !If
      - Never
      - AutoScalingRollingUpdate:
          MinInstancesInService: 1
      - !Ref AWS::NoValue
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3016"]);
    let cel_findings = selected_findings(&cel, template, &["E3016"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "an unreachable policy branch must not count as present: {rego_findings:?}");
}

#[test]
fn scalar_update_policy_has_structure_and_policy_diagnostics() {
    let template = r#"
Resources:
  ScalarUpdatePolicy:
    Type: AWS::AutoScaling::AutoScalingGroup
    UpdatePolicy: 7
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3001", "E3016"]);
    let cel_findings = selected_findings(&cel, template, &["E3001", "E3016"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 2, "both compatibility diagnostics must be emitted: {rego_findings:?}");
    assert!(rego_findings.iter().any(|finding| finding.starts_with("E3001|")));
    assert!(rego_findings.iter().any(|finding| {
        finding.starts_with("E3016|") && finding.contains("|ScalarUpdatePolicy|UpdatePolicy|7 is not of type 'object'|")
    }));
}

#[test]
fn fargate_scalar_gating_is_identical() {
    let template = r#"
Resources:
  IntegralFloat:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: 256.0
      Memory: 512.0
      ContainerDefinitions: [{Name: app, Image: nginx}]
  NonIntegralFloat:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: 256.5
      Memory: 512
      ContainerDefinitions: [{Name: app, Image: nginx}]
  CompositeCpu:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: [256]
      Memory: 512
      ContainerDefinitions: [{Name: app, Image: nginx}]
  DecimalEquivalent:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: "+2.0 vCPU"
      Memory: "+4.0 GB"
      ContainerDefinitions: [{Name: app, Image: nginx}]
  LeadingZeroEquivalent:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: "02 vCPU"
      Memory: "04 GB"
      ContainerDefinitions: [{Name: app, Image: nginx}]
  InvalidCpu:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: "128"
      Memory: "512"
      ContainerDefinitions: [{Name: app, Image: nginx}]
  ScientificCpu:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: "2e0 vCPU"
      Memory: "4 GB"
      ContainerDefinitions: [{Name: app, Image: nginx}]
  ScientificMemory:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: "2 vCPU"
      Memory: "4e0 GB"
      ContainerDefinitions: [{Name: app, Image: nginx}]
  LeadingCpuWhitespace:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: " 2 vCPU"
      Memory: "4 GB"
      ContainerDefinitions: [{Name: app, Image: nginx}]
  LeadingMemoryWhitespace:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: "2 vCPU"
      Memory: " 4 GB"
      ContainerDefinitions: [{Name: app, Image: nginx}]
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3047", "E3048"]);
    let cel_findings = selected_findings(&cel, template, &["E3047", "E3048"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 8, "only invalid scalar spellings and sizes should fire: {rego_findings:?}");
    for clean_resource in
        ["IntegralFloat", "NonIntegralFloat", "CompositeCpu", "DecimalEquivalent", "LeadingZeroEquivalent"]
    {
        assert!(
            rego_findings.iter().all(|finding| !finding.contains(clean_resource)),
            "{clean_resource} must not produce Fargate size findings: {rego_findings:?}"
        );
    }
    for (invalid_resource, expected_count) in [
        ("InvalidCpu", 2),
        ("ScientificCpu", 2),
        ("ScientificMemory", 1),
        ("LeadingCpuWhitespace", 2),
        ("LeadingMemoryWhitespace", 1),
    ] {
        assert_eq!(
            rego_findings.iter().filter(|finding| finding.contains(invalid_resource)).count(),
            expected_count,
            "{invalid_resource} must produce the expected Fargate size findings: {rego_findings:?}"
        );
    }
    let cpu_value_findings = rego_findings.iter().filter(|finding| finding.starts_with("E3048|")).collect::<Vec<_>>();
    assert_eq!(cpu_value_findings.len(), 3, "expected one Cpu value finding per invalid Cpu: {rego_findings:?}");
    assert!(cpu_value_findings.iter().all(|finding| {
        finding.contains(
            "Valid sizes are ['256', '512', '1024', '2048', '4096', '8192', '16384', '32768'] CPU units or ['0.25', '0.5', '1', '2', '4', '8', '16', '32'] vCPU.",
        ) && finding.contains("Use a valid Fargate Cpu size in CPU units or vCPU")
            && !finding.contains("Must be one of")
    }));
}

#[test]
fn fargate_parameter_scenarios_are_not_treated_as_deployment_values() {
    let template = r#"
Parameters:
  Cpu:
    Type: Number
    Default: 16384
    AllowedValues: [256, 512, 1024, 2048, 4096, 8192, 16384]
  Memory:
    Type: Number
    Default: 49152
  CpuList:
    Type: CommaDelimitedList
    Default: "2048"
  Prefix:
    Type: String
    Default: "1"
  Suffix:
    Type: String
    Default: "024"
  Environment:
    Type: String
    Default: small
    AllowedValues: [small, large]
Mappings:
  TaskSizes:
    small: {Cpu: 256, Memory: 512}
    large: {Cpu: 8192, Memory: 49152}
Conditions:
  UseParameter: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  ParameterizedPair:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: !Ref Cpu
      Memory: !Ref Memory
      ContainerDefinitions: [{Name: app, Image: nginx}]
  ParameterizedCpu:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: !Ref Cpu
      Memory: 49152
      ContainerDefinitions: [{Name: app, Image: nginx}]
  ParameterizedMemory:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: 256
      Memory: !Ref Memory
      ContainerDefinitions: [{Name: app, Image: nginx}]
  MappedPair:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: !FindInMap [TaskSizes, !Ref Environment, Cpu]
      Memory: !FindInMap [TaskSizes, !Ref Environment, Memory]
      ContainerDefinitions: [{Name: app, Image: nginx}]
  JoinedCpu:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: !Join ["", [!Ref Cpu]]
      Memory: 49152
      ContainerDefinitions: [{Name: app, Image: nginx}]
  HoistedSelect:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu:
        Fn::Select:
          - 0
          - - Fn::If: [UseParameter, !Ref Cpu, 512]
      Memory: 512
      ContainerDefinitions: [{Name: app, Image: nginx}]
  HoistedJoin:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu:
        Fn::Join:
          - ""
          - Fn::If: [UseParameter, !Ref CpuList, ["512"]]
      Memory: 512
      ContainerDefinitions: [{Name: app, Image: nginx}]
  SubstitutedCpu:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: !Sub "${Prefix}${Suffix}"
      Memory: 512
      ContainerDefinitions: [{Name: app, Image: nginx}]
  ConditionalCpu:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: !If [UseParameter, !Ref Cpu, 512]
      Memory: 512
      ContainerDefinitions: [{Name: app, Image: nginx}]
  ConditionalMemory:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: 256
      Memory: !If [UseParameter, !Ref Memory, 4096]
      ContainerDefinitions: [{Name: app, Image: nginx}]
  LiteralInvalid:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: 256
      Memory: 4096
      ContainerDefinitions: [{Name: app, Image: nginx}]
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3047"]);
    let cel_findings = selected_findings(&cel, template, &["E3047"]);

    assert_eq!(rego_findings, cel_findings, "parameter handling must match across engines");
    assert_eq!(rego_findings.len(), 5, "only invalid literal scenarios should be reported: {rego_findings:?}");
    for (resource, message) in [
        ("ConditionalCpu", "Cpu 512 is not compatible with Memory 512 for Fargate"),
        ("ConditionalMemory", "Cpu 256 is not compatible with Memory 4096 for Fargate"),
        ("HoistedSelect", "Cpu 512 is not compatible with Memory 512 for Fargate"),
        ("HoistedJoin", "Cpu '512' is not compatible with Memory 512 for Fargate"),
        ("LiteralInvalid", "Cpu 256 is not compatible with Memory 4096 for Fargate"),
    ] {
        assert!(
            rego_findings.iter().any(|finding| finding.contains(resource) && finding.contains(message)),
            "missing literal-scenario finding for {resource}: {rego_findings:?}"
        );
    }
    for resource in
        ["ParameterizedPair", "ParameterizedCpu", "ParameterizedMemory", "MappedPair", "JoinedCpu", "SubstitutedCpu"]
    {
        assert!(
            rego_findings.iter().all(|finding| !finding.contains(resource)),
            "parameter-derived values must not be reported for {resource}: {rego_findings:?}"
        );
    }
}

#[test]
fn fargate_parameter_overrides_are_validated_as_deployment_values() {
    let template = r#"
Parameters:
  Cpu:
    Type: Number
    Default: 8192
    AllowedValues: [256, 8192]
  Memory:
    Type: Number
    Default: 49152
  Prefix:
    Type: String
    Default: "8"
  Suffix:
    Type: String
    Default: "192"
  RuntimeCpu:
    Type: AWS::SSM::Parameter::Value<String>
    Default: /ecs/task/cpu
Resources:
  DirectTask:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: !Ref Cpu
      Memory: !Ref Memory
      ContainerDefinitions: [{Name: app, Image: nginx}]
  SubstitutedTask:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: !Sub "${Prefix}${Suffix}"
      Memory: !Ref Memory
      ContainerDefinitions: [{Name: app, Image: nginx}]
  SsmTask:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: !Ref RuntimeCpu
      Memory: 512
      ContainerDefinitions: [{Name: app, Image: nginx}]
"#;
    let invalid_config = ValidateConfig {
        parameter_overrides: [
            ("Cpu".into(), "256".into()),
            ("Memory".into(), "4096".into()),
            ("Prefix".into(), "2".into()),
            ("Suffix".into(), "56".into()),
            ("RuntimeCpu".into(), "/ecs/task/cpu".into()),
        ]
        .into_iter()
        .collect(),
        ..Default::default()
    };
    let partial_config = ValidateConfig {
        parameter_overrides: [
            ("Cpu".into(), "256".into()),
            ("Memory".into(), "4096".into()),
            ("Suffix".into(), "56".into()),
            ("RuntimeCpu".into(), "/ecs/task/cpu".into()),
        ]
        .into_iter()
        .collect(),
        ..Default::default()
    };
    let valid_config = ValidateConfig {
        parameter_overrides: [
            ("Cpu".into(), "8192".into()),
            ("Memory".into(), "49152".into()),
            ("Prefix".into(), "8".into()),
            ("Suffix".into(), "192".into()),
            ("RuntimeCpu".into(), "/ecs/task/cpu".into()),
        ]
        .into_iter()
        .collect(),
        ..Default::default()
    };
    let (rego, cel) = engines();
    let rego_invalid = selected_findings_with_config(&rego, template, &["E3047"], invalid_config.clone());
    let cel_invalid = selected_findings_with_config(&cel, template, &["E3047"], invalid_config);
    let rego_partial = selected_findings_with_config(&rego, template, &["E3047"], partial_config.clone());
    let cel_partial = selected_findings_with_config(&cel, template, &["E3047"], partial_config);
    let rego_valid = selected_findings_with_config(&rego, template, &["E3047"], valid_config.clone());
    let cel_valid = selected_findings_with_config(&cel, template, &["E3047"], valid_config);

    assert_eq!(rego_invalid, cel_invalid, "invalid overrides must match across engines");
    assert_eq!(rego_invalid.len(), 2, "each invalid supplied pair must be reported: {rego_invalid:?}");
    assert!(rego_invalid.iter().any(|finding| finding.contains("DirectTask")));
    assert!(rego_invalid.iter().any(|finding| finding.contains("SubstitutedTask")));
    assert_eq!(rego_partial, cel_partial, "partial overrides must match across engines");
    assert_eq!(rego_partial.len(), 1, "only the fully supplied pair may be reported: {rego_partial:?}");
    assert!(rego_partial[0].contains("DirectTask"));
    assert_eq!(rego_valid, cel_valid, "valid overrides must match across engines");
    assert!(rego_valid.is_empty(), "valid supplied pairs must not be reported: {rego_valid:?}");
    for findings in [&rego_invalid, &rego_partial, &rego_valid] {
        assert!(findings.iter().all(|finding| !finding.contains("SsmTask")));
    }
}

#[test]
fn conditional_fargate_task_sizes_check_both_branch_orders() {
    let template = r#"
Conditions:
  UseFirst: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  CpuInvalidThenValid:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: !If [UseFirst, "512", "256"]
      Memory: "512"
      ContainerDefinitions: [{Name: app, Image: nginx}]
  CpuValidThenInvalid:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: !If [UseFirst, "256", "512"]
      Memory: "512"
      ContainerDefinitions: [{Name: app, Image: nginx}]
  CorrelatedFargateThenEc2:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: !If [UseFirst, [FARGATE], [EC2]]
      NetworkMode: !If [UseFirst, awsvpc, bridge]
      Cpu: !If [UseFirst, "256", "512"]
      Memory: "512"
      ContainerDefinitions: [{Name: app, Image: nginx}]
  CorrelatedEc2ThenFargate:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: !If [UseFirst, [EC2], [FARGATE]]
      NetworkMode: !If [UseFirst, bridge, awsvpc]
      Cpu: !If [UseFirst, "512", "256"]
      Memory: "512"
      ContainerDefinitions: [{Name: app, Image: nginx}]
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3047"]);
    let cel_findings = selected_findings(&cel, template, &["E3047"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 2, "each reachable invalid Fargate deployment must be reported: {rego_findings:?}");
    assert!(rego_findings.iter().any(|finding| finding.contains("CpuInvalidThenValid")));
    assert!(rego_findings.iter().any(|finding| finding.contains("CpuValidThenInvalid")));
    assert!(rego_findings.iter().all(|finding| !finding.contains("Correlated")));
}

#[test]
fn dynamic_throughput_is_not_reported_missing() {
    let template = r#"
Parameters:
  Throughput:
    Type: String
Resources:
  Table:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: PROVISIONED
      AttributeDefinitions: [{AttributeName: id, AttributeType: S}]
      KeySchema: [{AttributeName: id, KeyType: HASH}]
      ProvisionedThroughput: !Ref Throughput
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3639"]);
    let cel_findings = selected_findings(&cel, template, &["E3639"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "dynamic throughput may be present at deployment: {rego_findings:?}");
}

#[test]
fn dynamic_iam_field_does_not_hide_literal_defect() {
    let template = r#"
Parameters:
  RuntimeAction:
    Type: String
  BucketArn:
    Type: String
Resources:
  IntrinsicPolicy:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Statement:
          - Effect: Allow
            Principal: {Service: lambda.amazonaws.com}
            Action: sts:AssumeRole
      Policies:
        - PolicyName: intrinsic
          PolicyDocument:
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: !Join ["", [!Ref BucketArn, "/*"]]
  InvalidSibling:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Statement:
          - Effect: Allow
            Principal: {Service: lambda.amazonaws.com}
            Action: sts:AssumeRole
      Policies:
        - PolicyName: invalid
          PolicyDocument:
            Statement:
              - Effect: DefinitelyNotAllow
                Action: !Ref RuntimeAction
                Resource: "*"
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3510"]);
    let cel_findings = selected_findings(&cel, template, &["E3510"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 1, "only the literal Effect defect should be reported: {rego_findings:?}");
    assert!(rego_findings[0].contains("Statement.0.Effect"));
}

#[test]
fn sso_not_action_warning_is_identical() {
    let template = r#"
Resources:
  PermissionSet:
    Type: AWS::SSO::PermissionSet
    Properties:
      InstanceArn: arn:aws:sso:::instance/ssoins-1234567890123456
      Name: RestrictedAdministration
      InlinePolicy:
        Statement:
          - Effect: Allow
            NotAction: iam:DeleteUser
            Resource: "*"
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["W2512"]);
    let cel_findings = selected_findings(&cel, template, &["W2512"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 1, "the Allow/NotAction statement should produce one warning");
}

#[test]
fn empty_identity_policy_document_is_identical() {
    let template = r#"
Resources:
  EmptyPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: Empty
      Roles: [ExampleRole]
      PolicyDocument: {}
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3510"]);
    let cel_findings = selected_findings(&cel, template, &["E3510"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 1, "the empty document should produce one required-Statement finding");
}

#[test]
fn sam_application_requires_both_stateful_resource_policies() {
    let template = r#"
Transform: AWS::Serverless-2016-10-31
Resources:
  NestedApplication:
    Type: AWS::Serverless::Application
    Properties:
      Location: https://example.com/nested-template.yaml
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["I3011"]);
    let cel_findings = selected_findings(&cel, template, &["I3011"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 2, "the generated stack needs both lifecycle policies: {rego_findings:?}");
    assert!(rego_findings.iter().any(|finding| finding.contains("'DeletionPolicy'")));
    assert!(rego_findings.iter().any(|finding| finding.contains("'UpdateReplacePolicy'")));
}

#[test]
fn sam_simple_table_requires_both_stateful_resource_policies() {
    let template = r#"
Transform: AWS::Serverless-2016-10-31
Resources:
  Table:
    Type: AWS::Serverless::SimpleTable
    Properties:
      TableName: example-table
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["I3011"]);
    let cel_findings = selected_findings(&cel, template, &["I3011"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 2, "the generated table needs both lifecycle policies: {rego_findings:?}");
    assert!(rego_findings.iter().any(|finding| finding.contains("'DeletionPolicy'")));
    assert!(rego_findings.iter().any(|finding| finding.contains("'UpdateReplacePolicy'")));
}

#[test]
fn dynamic_properties_do_not_imply_missing_retention_period() {
    let template = r#"
Parameters:
  Stage:
    Type: String
  RetentionDays:
    Type: Number
Conditions:
  IsProduction: !Equals [!Ref Stage, production]
  IsNotProduction: !Not [!Condition IsProduction]
Resources:
  DynamicPropertiesQueue:
    Type: AWS::SQS::Queue
    Properties:
      Fn::Transform:
        Name: AWS::Include
        Parameters:
          Location: s3://example-bucket/queue-properties.yaml
  SiblingTransformQueue:
    Type: AWS::SQS::Queue
    Properties:
      QueueName: example-queue
      Fn::Transform:
        Name: AWS::Include
        Parameters:
          Location: s3://example-bucket/queue-properties.yaml
  ResourceTransformQueue:
    Type: AWS::SQS::Queue
    Fn::Transform:
      Name: AWS::Include
      Parameters:
        Location: s3://example-bucket/queue-resource.yaml
  NestedTransformQueue:
    Type: AWS::SQS::Queue
    Properties:
      Tags:
        Fn::Transform:
          Name: AWS::Include
          Parameters:
            Location: s3://example-bucket/queue-tags.yaml
  DynamicRetentionQueue:
    Type: AWS::SQS::Queue
    Properties:
      MessageRetentionPeriod: !Ref RetentionDays
  ConditionalSetQueue:
    Type: AWS::SQS::Queue
    Properties: !If
      - IsProduction
      - MessageRetentionPeriod: 1209600
      - MessageRetentionPeriod: 60
  ConditionalMacroOrSetQueue:
    Type: AWS::SQS::Queue
    Properties: !If
      - IsProduction
      - Fn::Transform:
          Name: AWS::Include
          Parameters:
            Location: s3://example-bucket/production-queue-properties.yaml
      - MessageRetentionPeriod: 60
  ConditionalMacroOnlyQueue:
    Type: AWS::SQS::Queue
    Properties: !If
      - IsProduction
      - Fn::Transform:
          Name: AWS::Include
          Parameters:
            Location: s3://example-bucket/production-queue-properties.yaml
      - Fn::Transform:
          Name: AWS::Include
          Parameters:
            Location: s3://example-bucket/development-queue-properties.yaml
  ConditionalRetentionQueue:
    Type: AWS::SQS::Queue
    Properties:
      MessageRetentionPeriod: !If [IsProduction, 1209600, !Ref AWS::NoValue]
  ResourceConditionAllowsAbsenceQueue:
    Type: AWS::SQS::Queue
    Condition: IsProduction
    Properties:
      MessageRetentionPeriod: !If [IsProduction, !Ref AWS::NoValue, 60]
  ResourceConditionExcludesAbsenceQueue:
    Type: AWS::SQS::Queue
    Condition: IsProduction
    Properties:
      MessageRetentionPeriod: !If [IsProduction, 60, !Ref AWS::NoValue]
  NegatedResourceConditionExcludesAbsenceQueue:
    Type: AWS::SQS::Queue
    Condition: IsNotProduction
    Properties:
      MessageRetentionPeriod: !If [IsProduction, !Ref AWS::NoValue, 60]
  CorrelatedConditionsExcludeAbsenceQueue:
    Type: AWS::SQS::Queue
    Properties:
      MessageRetentionPeriod: !If
        - IsProduction
        - 1209600
        - !If [IsNotProduction, 60, !Ref AWS::NoValue]
  ConditionalTransformQueue:
    Type: AWS::SQS::Queue
    Properties: !If
      - IsProduction
      - Fn::Transform:
          Name: AWS::Include
          Parameters:
            Location: s3://example-bucket/queue-properties.yaml
      - VisibilityTimeout: 900
  ConcreteQueue:
    Type: AWS::SQS::Queue
    Properties:
      QueueName: concrete-queue
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["I3013"]);
    let cel_findings = selected_findings(&cel, template, &["I3013"]);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(
        rego_findings.len(),
        5,
        "only known reachable missing retention periods are reported: {rego_findings:?}"
    );
    for resource in [
        "ConcreteQueue",
        "ConditionalRetentionQueue",
        "ConditionalTransformQueue",
        "NestedTransformQueue",
        "ResourceConditionAllowsAbsenceQueue",
    ] {
        assert!(rego_findings.iter().any(|finding| finding.contains(&format!("|{resource}|Properties|"))));
    }
    for resource in [
        "ConditionalMacroOnlyQueue",
        "ConditionalMacroOrSetQueue",
        "ConditionalSetQueue",
        "CorrelatedConditionsExcludeAbsenceQueue",
        "DynamicPropertiesQueue",
        "DynamicRetentionQueue",
        "NegatedResourceConditionExcludesAbsenceQueue",
        "ResourceConditionExcludesAbsenceQueue",
        "ResourceTransformQueue",
        "SiblingTransformQueue",
    ] {
        assert!(rego_findings.iter().all(|finding| !finding.contains(&format!("|{resource}|"))));
    }
}

#[test]
fn whole_properties_no_value_is_a_schema_type_error() {
    let template = r#"
Resources:
  Queue:
    Type: AWS::SQS::Queue
    Properties: !Ref AWS::NoValue
  MacroOwnedQueue:
    Type: AWS::SQS::Queue
    Properties: !Ref AWS::NoValue
    Fn::Transform:
      Name: AWS::Include
      Parameters:
        Location: s3://example-bucket/queue-resource.yaml
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["F3012", "I3013"]);
    let cel_findings = selected_findings(&cel, template, &["F3012", "I3013"]);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 1, "the non-object Properties value must produce one finding: {rego_findings:?}");
    assert!(
        rego_findings[0].contains("F3012|Fatal|Queue|Properties|{'Ref': 'AWS::NoValue'} is not of type 'object'"),
        "the whole Properties value must be rejected without a missing-retention cascade: {rego_findings:?}"
    );

    let rego_anchors = selected_finding_anchors(&rego, template, &["F3012"]);
    let cel_anchors = selected_finding_anchors(&cel, template, &["F3012"]);
    assert_eq!(rego_anchors, cel_anchors);
    assert_eq!(rego_anchors, ["Queue|Properties|5:5"]);
}

#[test]
fn omitted_dynamodb_billing_mode_requires_provisioned_throughput() {
    let template = r#"
Resources:
  Table:
    Type: AWS::DynamoDB::Table
    Properties:
      AttributeDefinitions:
        - AttributeName: id
          AttributeType: S
      KeySchema:
        - AttributeName: id
          KeyType: HASH
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3639"]);
    let cel_findings = selected_findings(&cel, template, &["E3639"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 1, "omitted BillingMode defaults to provisioned: {rego_findings:?}");
    assert!(rego_findings[0].contains("Properties.ProvisionedThroughput"));
    assert!(rego_findings[0].contains("BillingMode defaults to 'PROVISIONED'"));
}

#[test]
fn explicit_dynamodb_provisioned_mode_uses_explicit_requirement_message() {
    let template = r#"
Resources:
  Table:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: PROVISIONED
      AttributeDefinitions: [{AttributeName: id, AttributeType: S}]
      KeySchema: [{AttributeName: id, KeyType: HASH}]
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3639"]);
    let cel_findings = selected_findings(&cel, template, &["E3639"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 1, "explicit PROVISIONED mode requires throughput: {rego_findings:?}");
    assert!(rego_findings[0].contains("BillingMode is 'PROVISIONED'"));
    assert!(!rego_findings[0].contains("defaults"));
}

#[test]
fn conditional_provisioned_throughput_checks_every_reachable_branch() {
    let template = r#"
Conditions:
  UseProvisioned: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  ExplicitValueThenRemoved:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: PROVISIONED
      AttributeDefinitions: [{AttributeName: id, AttributeType: S}]
      KeySchema: [{AttributeName: id, KeyType: HASH}]
      ProvisionedThroughput: !If
        - UseProvisioned
        - {ReadCapacityUnits: 5, WriteCapacityUnits: 5}
        - !Ref AWS::NoValue
  ExplicitRemovedThenValue:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: PROVISIONED
      AttributeDefinitions: [{AttributeName: id, AttributeType: S}]
      KeySchema: [{AttributeName: id, KeyType: HASH}]
      ProvisionedThroughput: !If
        - UseProvisioned
        - !Ref AWS::NoValue
        - {ReadCapacityUnits: 5, WriteCapacityUnits: 5}
  DefaultValueThenRemoved:
    Type: AWS::DynamoDB::Table
    Properties:
      AttributeDefinitions: [{AttributeName: id, AttributeType: S}]
      KeySchema: [{AttributeName: id, KeyType: HASH}]
      ProvisionedThroughput: !If
        - UseProvisioned
        - {ReadCapacityUnits: 5, WriteCapacityUnits: 5}
        - !Ref AWS::NoValue
  DefaultRemovedThenValue:
    Type: AWS::DynamoDB::Table
    Properties:
      AttributeDefinitions: [{AttributeName: id, AttributeType: S}]
      KeySchema: [{AttributeName: id, KeyType: HASH}]
      ProvisionedThroughput: !If
        - UseProvisioned
        - !Ref AWS::NoValue
        - {ReadCapacityUnits: 5, WriteCapacityUnits: 5}
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3639"]);
    let cel_findings = selected_findings(&cel, template, &["E3639"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 4, "every reachable missing-throughput branch must be reported: {rego_findings:?}");
    assert_eq!(rego_findings.iter().filter(|finding| finding.contains("defaults")).count(), 2);
    assert_eq!(rego_findings.iter().filter(|finding| !finding.contains("defaults")).count(), 2);
}

#[test]
fn correlated_billing_mode_and_throughput_scenarios_are_valid() {
    let template = r#"
Conditions:
  UseProvisioned: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  ProvisionedThenOnDemand:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: !If [UseProvisioned, PROVISIONED, PAY_PER_REQUEST]
      AttributeDefinitions: [{AttributeName: id, AttributeType: S}]
      KeySchema: [{AttributeName: id, KeyType: HASH}]
      ProvisionedThroughput: !If
        - UseProvisioned
        - {ReadCapacityUnits: 5, WriteCapacityUnits: 5}
        - !Ref AWS::NoValue
  OnDemandThenProvisioned:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: !If [UseProvisioned, PAY_PER_REQUEST, PROVISIONED]
      AttributeDefinitions: [{AttributeName: id, AttributeType: S}]
      KeySchema: [{AttributeName: id, KeyType: HASH}]
      ProvisionedThroughput: !If
        - UseProvisioned
        - !Ref AWS::NoValue
        - {ReadCapacityUnits: 5, WriteCapacityUnits: 5}
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3639"]);
    let cel_findings = selected_findings(&cel, template, &["E3639"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "throughput is present in every PROVISIONED world: {rego_findings:?}");
}

#[test]
fn conditional_fargate_compatibility_checks_both_branch_orders() {
    let template = r#"
Conditions:
  UseFirst: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  FargateThenEc2MissingNetworkMode:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: !If [UseFirst, [FARGATE], [EC2]]
      Cpu: '256'
      Memory: '512'
      ContainerDefinitions: [{Name: app, Image: nginx, Essential: true}]
  Ec2ThenFargateMissingNetworkMode:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: !If [UseFirst, [EC2], [FARGATE]]
      Cpu: '256'
      Memory: '512'
      ContainerDefinitions: [{Name: app, Image: nginx, Essential: true}]
  CorrelatedFargateThenEc2:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: !If [UseFirst, [FARGATE], [EC2]]
      NetworkMode: !If [UseFirst, awsvpc, bridge]
      Cpu: '256'
      Memory: '512'
      ContainerDefinitions: [{Name: app, Image: nginx, Essential: true}]
  CorrelatedEc2ThenFargate:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: !If [UseFirst, [EC2], [FARGATE]]
      NetworkMode: !If [UseFirst, bridge, awsvpc]
      Cpu: '256'
      Memory: '512'
      ContainerDefinitions: [{Name: app, Image: nginx, Essential: true}]
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3048"]);
    let cel_findings = selected_findings(&cel, template, &["E3048"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 2, "only the two missing NetworkMode resources should fail: {rego_findings:?}");
    assert!(rego_findings.iter().all(|finding| finding.contains("NetworkMode to be specified")));
}

#[test]
fn whole_properties_fargate_requirements_follow_effective_branch() {
    let template = r#"
Conditions:
  IsFargate: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  ValidConditionalProperties:
    Type: AWS::ECS::TaskDefinition
    Properties: !If
      - IsFargate
      - RequiresCompatibilities: [FARGATE]
        NetworkMode: awsvpc
        Cpu: '256'
        Memory: '512'
        ContainerDefinitions: [{Name: app, Image: nginx, Essential: true}]
      - RequiresCompatibilities: [EC2]
        NetworkMode: bridge
        ContainerDefinitions: [{Name: app, Image: nginx, Essential: true}]
  MissingFargateProperties:
    Type: AWS::ECS::TaskDefinition
    Properties: !If
      - IsFargate
      - RequiresCompatibilities: [FARGATE]
        ContainerDefinitions: [{Name: app, Image: nginx, Essential: true}]
      - RequiresCompatibilities: [EC2]
        NetworkMode: bridge
        Cpu: '256'
        Memory: '512'
        ContainerDefinitions: [{Name: app, Image: nginx, Essential: true}]
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3048"]);
    let cel_findings = selected_findings(&cel, template, &["E3048"]);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 3, "only the incomplete Fargate branch should fail: {rego_findings:?}");
    assert!(rego_findings.iter().all(|finding| finding.contains("MissingFargateProperties")));
    assert!(rego_findings.iter().any(|finding| finding.contains("NetworkMode to be specified")));
    assert!(rego_findings.iter().any(|finding| finding.contains("Cpu to be specified")));
    assert!(rego_findings.iter().any(|finding| finding.contains("Memory to be specified")));
    assert!(rego_findings.iter().all(|finding| !finding.contains("ValidConditionalProperties")));
}

#[test]
fn fargate_placement_constraints_follow_compatible_scenarios() {
    let template = r#"
Parameters:
  PlacementExpression:
    Type: String
Conditions:
  IsFargate: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  Ec2OnlyPlacement:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: !If [IsFargate, [FARGATE], [EC2]]
      NetworkMode: !If [IsFargate, awsvpc, bridge]
      Cpu: '256'
      Memory: '512'
      PlacementConstraints: !If
        - IsFargate
        - !Ref AWS::NoValue
        - - Type: memberOf
            Expression: !Ref PlacementExpression
      ContainerDefinitions: [{Name: app, Image: nginx, Essential: true}]
  DirectFargatePlacement:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: '256'
      Memory: '512'
      PlacementConstraints:
        - Type: memberOf
          Expression: !Ref PlacementExpression
      ContainerDefinitions: [{Name: app, Image: nginx, Essential: true}]
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3048"]);
    let cel_findings = selected_findings(&cel, template, &["E3048"]);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 1, "only direct Fargate placement should fail: {rego_findings:?}");
    assert!(rego_findings[0].contains("DirectFargatePlacement"));
    assert!(rego_findings[0].contains("does not support PlacementConstraints"));
    assert!(!rego_findings[0].contains("Ec2OnlyPlacement"));
}

#[test]
fn conditional_fargate_logdriver_checks_all_branches() {
    let template = r#"
Conditions:
  UseSyslog: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  ConditionalBadDriver:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: '256'
      Memory: '512'
      ContainerDefinitions:
        - Name: app
          Image: nginx
          Essential: true
          LogConfiguration:
            LogDriver: !If [UseSyslog, syslog, awslogs]
  ConditionalGoodDrivers:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: '256'
      Memory: '512'
      ContainerDefinitions:
        - Name: app
          Image: nginx
          Essential: true
          LogConfiguration:
            LogDriver: !If [UseSyslog, awslogs, splunk]
  CorrelatedFargateEc2LogDriver:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: !If [UseSyslog, [FARGATE], [EC2]]
      NetworkMode: !If [UseSyslog, awsvpc, bridge]
      Cpu: '256'
      Memory: '512'
      ContainerDefinitions:
        - Name: app
          Image: nginx
          Essential: true
          LogConfiguration:
            LogDriver: !If [UseSyslog, awslogs, syslog]
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3048"]);
    let cel_findings = selected_findings(&cel, template, &["E3048"]);
    assert_eq!(rego_findings, cel_findings);
    // Only ConditionalBadDriver should fire (syslog branch is invalid for Fargate).
    // ConditionalGoodDrivers: both branches valid. CorrelatedFargateEc2LogDriver:
    // syslog is in the EC2 branch which is not reachable under a Fargate scenario.
    assert_eq!(rego_findings.len(), 1, "only the syslog branch in Fargate should fire: {rego_findings:?}");
    assert!(rego_findings[0].contains("syslog"));
    assert!(rego_findings[0].contains("ConditionalBadDriver"));
}

#[test]
fn conditional_fargate_logdriver_checks_second_container_list_branch() {
    let template = r#"
Conditions:
  UseFirst: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  ConditionalContainerList:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: '256'
      Memory: '512'
      ContainerDefinitions: !If
        - UseFirst
        - - Name: valid
            Image: nginx
            Essential: true
            LogConfiguration:
              LogDriver: awslogs
        - - Name: invalid
            Image: nginx
            Essential: true
            LogConfiguration:
              LogDriver: syslog
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3048"]);
    let cel_findings = selected_findings(&cel, template, &["E3048"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 1, "the invalid second list branch must be checked: {rego_findings:?}");
    assert!(rego_findings[0].contains("syslog"));
}

#[test]
fn conditional_fargate_logdriver_deduplicates_identical_findings() {
    let template = r#"
Conditions:
  CFirst: !Equals [!Ref AWS::Region, us-east-1]
  CSecond: !Equals [!Ref AWS::Region, us-west-2]
Resources:
  MultiConditionBadDriver:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      NetworkMode: awsvpc
      Cpu: '256'
      Memory: '512'
      ContainerDefinitions:
        - Name: app
          Image: nginx
          Essential: true
          LogConfiguration:
            LogDriver: syslog
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3048"]);
    let cel_findings = selected_findings(&cel, template, &["E3048"]);
    assert_eq!(rego_findings, cel_findings);
    // Only one finding even though unconditional Fargate means the finding
    // is reachable under every world.
    let logdriver_findings: Vec<_> = rego_findings.iter().filter(|f| f.contains("log driver")).collect();
    assert_eq!(logdriver_findings.len(), 1, "should deduplicate: {logdriver_findings:?}");
}

#[test]
fn dynamodb_conditional_index_reports_missing_definitions() {
    let template = r#"
Parameters:
  AddGSI:
    Type: String
Conditions:
  CreateGSI: !Equals [!Ref AddGSI, "true"]
Resources:
  TableWithConditionalGSI:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: PAY_PER_REQUEST
      AttributeDefinitions:
        - AttributeName: pk
          AttributeType: S
        - AttributeName: gsi_pk
          AttributeType: S
      KeySchema:
        - AttributeName: pk
          KeyType: HASH
        - AttributeName: missing_sk
          KeyType: RANGE
      GlobalSecondaryIndexes: !If
        - CreateGSI
        - - IndexName: gsi1
            KeySchema:
              - AttributeName: gsi_pk
                KeyType: HASH
            Projection:
              ProjectionType: ALL
        - !Ref AWS::NoValue
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3039"]);
    let cel_findings = selected_findings(&cel, template, &["E3039"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 2, "both index-presence worlds must be checked: {rego_findings:?}");
    assert!(rego_findings.iter().all(|finding| finding.contains("missing definitions: [missing_sk]")));
    assert_eq!(
        rego_findings.iter().filter(|finding| finding.contains("unused definitions: [gsi_pk]")).count(),
        1,
        "the index-absent world must expose its unused definition: {rego_findings:?}"
    );
}

#[test]
fn dynamodb_conditional_index_false_branch_reports_missing_definition() {
    let template = r#"
Parameters:
  AddGSI:
    Type: String
Conditions:
  CreateGSI: !Equals [!Ref AddGSI, "true"]
Resources:
  TableWithConditionalGSI:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: PAY_PER_REQUEST
      AttributeDefinitions:
        - AttributeName: pk
          AttributeType: S
      KeySchema:
        - AttributeName: pk
          KeyType: HASH
      GlobalSecondaryIndexes: !If
        - CreateGSI
        - !Ref AWS::NoValue
        - - IndexName: gsi1
            KeySchema:
              - AttributeName: missing_gsi_pk
                KeyType: HASH
            Projection:
              ProjectionType: ALL
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3039"]);
    let cel_findings = selected_findings(&cel, template, &["E3039"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 1, "Expected missing definition finding: {rego_findings:?}");
    assert!(rego_findings[0].contains("missing definitions: [missing_gsi_pk]"));
}

#[test]
fn dynamodb_conditional_index_reports_unused_definition_when_absent() {
    let template = r#"
Parameters:
  AddGSI:
    Type: String
Conditions:
  CreateGSI: !Equals [!Ref AddGSI, "true"]
Resources:
  TableWithConditionalGSI:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: PAY_PER_REQUEST
      AttributeDefinitions:
        - AttributeName: pk
          AttributeType: S
        - AttributeName: gsi_pk
          AttributeType: S
      KeySchema:
        - AttributeName: pk
          KeyType: HASH
      GlobalSecondaryIndexes: !If
        - CreateGSI
        - - IndexName: gsi1
            KeySchema:
              - AttributeName: gsi_pk
                KeyType: HASH
            Projection:
              ProjectionType: ALL
        - !Ref AWS::NoValue
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3039"]);
    let cel_findings = selected_findings(&cel, template, &["E3039"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 1, "the index-absent world must be reported: {rego_findings:?}");
    assert!(rego_findings[0].contains("unused definitions: [gsi_pk]"));
}

#[test]
fn dynamodb_unknown_gsi_does_not_skip_concrete_lsi_attributes() {
    let template = r#"
Parameters:
  GsiAttribute:
    Type: String
Resources:
  Table:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: PAY_PER_REQUEST
      AttributeDefinitions:
        - {AttributeName: pk, AttributeType: S}
        - {AttributeName: sk, AttributeType: S}
      KeySchema:
        - {AttributeName: pk, KeyType: HASH}
        - {AttributeName: sk, KeyType: RANGE}
      GlobalSecondaryIndexes:
        - IndexName: dynamic
          KeySchema:
            - {AttributeName: !Ref GsiAttribute, KeyType: HASH}
          Projection: {ProjectionType: ALL}
      LocalSecondaryIndexes:
        - IndexName: concrete
          KeySchema:
            - {AttributeName: pk, KeyType: HASH}
            - {AttributeName: lsi_sort, KeyType: RANGE}
          Projection: {ProjectionType: ALL}
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3039"]);
    let cel_findings = selected_findings(&cel, template, &["E3039"]);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 1, "the concrete LSI reference must still be validated: {rego_findings:?}");
    assert!(rego_findings[0].contains("missing definitions: [lsi_sort]"));
    assert!(!rego_findings[0].contains("unused definitions"));
}

#[test]
fn identity_policy_novalue_required_members_are_checked_per_scenario() {
    let template = r#"
Conditions:
  UsePositiveMember: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  MissingAction:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          - Effect: Allow
            Action: !If [UsePositiveMember, s3:GetObject, !Ref AWS::NoValue]
            Resource: "*"
  MissingResource:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          - Effect: Allow
            Action: s3:GetObject
            Resource: !If [UsePositiveMember, "*", !Ref AWS::NoValue]
  MutuallyExclusiveActions:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          - Effect: Allow
            Action: !If [UsePositiveMember, s3:GetObject, !Ref AWS::NoValue]
            NotAction: !If [UsePositiveMember, !Ref AWS::NoValue, s3:DeleteObject]
            Resource: "*"
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3510"]);
    let cel_findings = selected_findings(&cel, template, &["E3510"]);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 2, "only scenarios with a removed required member should fail: {rego_findings:?}");
    assert!(rego_findings.iter().any(|finding| {
        finding.contains("MissingAction")
            && finding.contains("Only one of ['Action', 'NotAction'] is a required property")
    }));
    assert!(rego_findings.iter().any(|finding| {
        finding.contains("MissingResource")
            && finding.contains("Only one of ['Resource', 'NotResource'] is a required property")
    }));
    assert!(rego_findings.iter().all(|finding| !finding.contains("MutuallyExclusiveActions")));
}

#[test]
fn identity_policy_id_is_rejected_regardless_of_scalar_type() {
    let template = r#"
Resources:
  StringId:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Id: identity-policy-id
        Statement: [{Effect: Allow, Action: s3:GetObject, Resource: "*"}]
  NumericId:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Id: 123
        Statement: [{Effect: Allow, Action: s3:GetObject, Resource: "*"}]
  BooleanId:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Id: true
        Statement: [{Effect: Allow, Action: s3:GetObject, Resource: "*"}]
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3510"]);
    let cel_findings = selected_findings(&cel, template, &["E3510"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 3, "identity-policy Id is forbidden regardless of value type: {rego_findings:?}");
    assert!(rego_findings.iter().all(|finding| finding.contains("Properties.PolicyDocument.Id")));
    assert!(
        rego_findings
            .iter()
            .all(|finding| finding.contains("Additional properties are not allowed ('Id' was unexpected)"))
    );
}

#[test]
fn identity_policy_conditional_and_intrinsic_sibling_findings_are_identical() {
    let template = r#"
Parameters:
  ResourceArn:
    Type: String
Conditions:
  UseValid: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  ConditionalPolicy:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          - Effect: Allow
            Action: s3:GetObject
            Resource: !If [UseValid, "arn:aws:s3:::bucket/*", "not-an-arn"]
  SiblingPolicy:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          - Effect: Allow
            Action: s3:GetObject
            Resource:
              - !Ref ResourceArn
              - also-not-an-arn
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3510"]);
    let cel_findings = selected_findings(&cel, template, &["E3510"]);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 2, "both authored invalid branches must be reported: {rego_findings:?}");
    assert!(
        rego_findings.iter().any(|finding| finding.contains("ConditionalPolicy") && finding.contains("not-an-arn"))
    );
    assert!(
        rego_findings.iter().any(|finding| {
            finding.contains("SiblingPolicy")
                && finding.contains("Properties.PolicyDocument.Statement.0.Resource.1")
                && finding.contains("also-not-an-arn")
        }),
        "the intrinsic list item must not suppress its literal sibling: {rego_findings:?}"
    );
}

#[test]
fn identity_policy_scenario_gap_findings_match_with_exact_spans() {
    let template = r#"
Parameters:
  WholeArn:
    Type: String
    Default: not-an-arn
Conditions:
  IsProd: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  IdenticalBranches:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          - Effect: Allow
            Action: s3:GetObject
            Resource: !If
              - IsProd
              - not-an-arn
              - not-an-arn
  LiteralAndMalformedSub:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          - Effect: Allow
            Action: s3:GetObject
            Resource: !If
              - IsProd
              - !Sub 'bad-${AWS::AccountId}'
              - also-not-an-arn
  ValidSub:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          - {Effect: Allow, Action: s3:GetObject, Resource: !Sub 'arn:${AWS::Partition}:s3:::bucket/*'}
  IndeterminateSub:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          - {Effect: Allow, Action: s3:GetObject, Resource: !Sub '${WholeArn}'}
  RawPlaceholders:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          - {Effect: Allow, Action: s3:GetObject, Resource: 'arn:aws:s3:::${BucketName}/*'}
          - {Effect: Deny, Action: s3:DeleteObject, NotResource: 'arn:aws:s3:::${ProtectedBucket}/*'}
  ShiftedLiteralNull:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          - Effect: Allow
            Action:
              - !If [IsProd, !Ref AWS::NoValue, s3:GetObject]
              - null
            Resource: '*'
  EmptyNotAction:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          - Effect: Allow
            NotAction:
              - !If [IsProd, !Ref AWS::NoValue, s3:GetObject]
              - !If [IsProd, !Ref AWS::NoValue, s3:PutObject]
            Resource: '*'
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E3510"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E3510"]);

    assert_eq!(rego_findings, cel_findings, "IAM diagnostics must match through source spans");
    assert_eq!(rego_findings.len(), 8, "expected every and only authored IAM defect: {rego_findings:#?}");
    assert_eq!(
        rego_findings.iter().filter(|finding| finding.contains("IdenticalBranches")).count(),
        2,
        "identical branches must remain distinct by source span: {rego_findings:#?}"
    );
    assert_eq!(
        rego_findings.iter().filter(|finding| finding.contains("LiteralAndMalformedSub")).count(),
        2,
        "both the malformed Sub and literal branch must fire: {rego_findings:#?}"
    );
    assert_eq!(rego_findings.iter().filter(|finding| finding.contains("RawPlaceholders")).count(), 2);
    assert!(rego_findings.iter().any(|finding| {
        finding.contains("ShiftedLiteralNull")
            && finding.contains("Properties.PolicyDocument.Statement.0.Action.1")
            && finding.contains("not of type 'string'")
    }));
    assert!(rego_findings.iter().any(|finding| {
        finding.contains("EmptyNotAction")
            && finding.contains("Properties.PolicyDocument.Statement.0.NotAction")
            && finding.contains("too short")
    }));
    assert!(rego_findings.iter().all(|finding| !finding.contains("ValidSub")));
    assert!(rego_findings.iter().all(|finding| !finding.contains("IndeterminateSub")));
}

#[test]
fn identity_policy_resource_arn_boundaries_are_identical() {
    let template = r#"
Resources:
  InvalidResources:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          - {Effect: Allow, Action: s3:GetObject, Resource: 'not-an-arn-${aws:username}'}
          - {Effect: Allow, Action: s3:GetObject, Resource: 'arn:aws:*:::bucket/key'}
          - {Effect: Allow, Action: s3:GetObject, Resource: 'arn:aws:s3:us-east-1:${aws:username}:bucket/key'}
  ValidResources:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          - {Effect: Allow, Action: sqs:SendMessage, Resource: 'arn:aws:sqs'}
          - {Effect: Allow, Action: iam:GetUser, Resource: !Sub 'arn:${AWS::Partition}:iam::${AWS::AccountId}:user/${aws:username}'}
          - {Effect: Allow, Action: s3:GetObject, Resource: 'arn:*:s3:::bucket/key'}
          - {Effect: Allow, Action: s3:GetObject, Resource: '*'}
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3510"]);
    let cel_findings = selected_findings(&cel, template, &["E3510"]);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 3, "only the three malformed resource strings should fail: {rego_findings:?}");
    assert!(rego_findings.iter().all(|finding| finding.contains("InvalidResources")));
}

#[test]
fn resource_policy_string_id_is_allowed() {
    let template = r#"
Resources:
  Bucket:
    Type: AWS::S3::Bucket
  Policy:
    Type: AWS::S3::BucketPolicy
    Properties:
      Bucket: !Ref Bucket
      PolicyDocument:
        Version: "2012-10-17"
        Id: resource-policy-id
        Statement:
          - Effect: Allow
            Principal: "*"
            Action: s3:GetObject
            Resource: "*"
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3510", "E3512"]);
    let cel_findings = selected_findings(&cel, template, &["E3510", "E3512"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "resource-based policies may contain a string Id: {rego_findings:?}");
}

#[test]
fn e3510_conditional_whole_policies_validates_both_branches() {
    let template = r#"
Parameters:
  Env:
    Type: String
    Default: prod
Conditions:
  IsProd: !Equals [!Ref Env, prod]
Resources:
  Role:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: lambda.amazonaws.com
            Action: sts:AssumeRole
      Policies: !If
        - IsProd
        - - PolicyName: P1
            PolicyDocument:
              Version: '2012-10-17'
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: not-an-arn
          - PolicyName: P2
            PolicyDocument:
              Version: '2012-10-17'
              Statement:
                - Effect: Allow
                  Action: logs:*
                  Resource: '*'
        - - PolicyName: Dev
            PolicyDocument:
              Version: '2012-10-17'
              Statement:
                - Effect: Allow
                  Action: s3:*
                  Resource: also-bad
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3510"]);
    let cel_findings = selected_findings(&cel, template, &["E3510"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 2, "both branches with bad ARNs must fire: {rego_findings:?}");
}

#[test]
fn w2512_conditional_whole_policies_notaction_branch() {
    let template = r#"
Parameters:
  Env:
    Type: String
    Default: prod
Conditions:
  IsProd: !Equals [!Ref Env, prod]
Resources:
  Role:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: lambda.amazonaws.com
            Action: sts:AssumeRole
      Policies: !If
        - IsProd
        - - PolicyName: ProdWide
            PolicyDocument:
              Version: '2012-10-17'
              Statement:
                - Effect: Allow
                  NotAction: iam:*
                  Resource: '*'
        - - PolicyName: DevNarrow
            PolicyDocument:
              Version: '2012-10-17'
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: '*'
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["W2512"]);
    let cel_findings = selected_findings(&cel, template, &["W2512"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 1, "NotAction in one branch must fire: {rego_findings:?}");
}

#[test]
fn w2512_single_object_statement_fires() {
    let template = r#"
Resources:
  Policy:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Version: '2012-10-17'
        Statement:
          Effect: Allow
          NotAction: iam:*
          Resource: '*'
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["W2512"]);
    let cel_findings = selected_findings(&cel, template, &["W2512"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 1, "single-object Statement with NotAction must fire: {rego_findings:?}");
}

#[test]
fn w2512_novalue_branch_does_not_false_positive() {
    let template = r#"
Parameters:
  Env:
    Type: String
    Default: prod
Conditions:
  IsProd: !Equals [!Ref Env, prod]
Resources:
  Role:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: lambda.amazonaws.com
            Action: sts:AssumeRole
      Policies: !If
        - IsProd
        - - PolicyName: P1
            PolicyDocument:
              Version: '2012-10-17'
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: '*'
        - !Ref AWS::NoValue
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["W2512"]);
    let cel_findings = selected_findings(&cel, template, &["W2512"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "NoValue branch must not false-positive: {rego_findings:?}");
}

#[test]
fn e3510_novalue_branch_suppressed() {
    let template = r#"
Parameters:
  Env:
    Type: String
    Default: prod
Conditions:
  IsProd: !Equals [!Ref Env, prod]
Resources:
  Role:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: lambda.amazonaws.com
            Action: sts:AssumeRole
      Policies: !If
        - IsProd
        - - PolicyName: P1
            PolicyDocument:
              Version: '2012-10-17'
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: '*'
        - !Ref AWS::NoValue
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3510"]);
    let cel_findings = selected_findings(&cel, template, &["E3510"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "NoValue Policies branch must not fire E3510: {rego_findings:?}");
}

#[test]
fn e3510_different_branch_list_lengths() {
    let template = r#"
Parameters:
  Env:
    Type: String
    Default: prod
Conditions:
  IsProd: !Equals [!Ref Env, prod]
Resources:
  Role:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: lambda.amazonaws.com
            Action: sts:AssumeRole
      Policies: !If
        - IsProd
        - - PolicyName: P1
            PolicyDocument:
              Version: '2012-10-17'
              Statement:
                - Effect: Allow
                  Action: s3:Get*
                  Resource: '*'
          - PolicyName: P2
            PolicyDocument:
              Version: '2012-10-17'
              Statement:
                - Effect: Allow
                  Action: logs:*
                  Resource: '*'
        - - PolicyName: SingleDev
            PolicyDocument:
              Version: '2012-10-17'
              Statement:
                - Effect: Allow
                  Action: s3:*
                  Resource: '*'
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3510"]);
    let cel_findings = selected_findings(&cel, template, &["E3510"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "valid templates with different branch lengths must not fire: {rego_findings:?}");
}

#[test]
fn w2512_dynamic_and_reachability_boundaries() {
    let template = r#"
Parameters:
  Unknown:
    Type: String
  Env:
    Type: String
    Default: prod
Conditions:
  IsProd: !Equals [!Ref Env, prod]
Resources:
  WholeDocument:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument: !Ref Unknown
  UnknownStatement:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement: !Ref Unknown
  UnknownEffect:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          Effect: !Ref Unknown
          NotAction: iam:*
          Resource: '*'
  RemovedNotAction:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          Effect: Allow
          Action: s3:GetObject
          NotAction: !Ref AWS::NoValue
          Resource: '*'
  DenyNotAction:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          Effect: Deny
          NotAction: iam:*
          Resource: '*'
  UnknownNotAction:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Statement:
          Effect: Allow
          NotAction: !Ref Unknown
          Resource: '*'
  CorrelatedPolicy:
    Type: AWS::IAM::ManagedPolicy
    Condition: IsProd
    Properties:
      PolicyDocument:
        Statement: !If
          - IsProd
          - Effect: Allow
            Action: s3:GetObject
            Resource: '*'
          - Effect: Allow
            NotAction: iam:*
            Resource: '*'
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["W2512"]);
    let cel_findings = selected_findings(&cel, template, &["W2512"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(
        rego_findings.len(),
        1,
        "only the authored unknown NotAction value is definitely in use: {rego_findings:?}"
    );
    assert!(rego_findings[0].contains("UnknownNotAction"));
}

#[test]
fn fargate_whole_properties_placement_follows_compatible_branch() {
    let template = r#"
Conditions:
  IsFargate: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  PlacementInFargateBranch:
    Type: AWS::ECS::TaskDefinition
    Properties: !If
      - IsFargate
      - RequiresCompatibilities: [FARGATE]
        NetworkMode: awsvpc
        Cpu: '256'
        Memory: '512'
        PlacementConstraints: [{Type: memberOf, Expression: 'attribute:ecs.instance-type =~ t3.*'}]
        ContainerDefinitions: [{Name: app, Image: nginx}]
      - RequiresCompatibilities: [EC2]
        ContainerDefinitions: [{Name: app, Image: nginx}]
  PlacementOnlyInEc2Branch:
    Type: AWS::ECS::TaskDefinition
    Properties: !If
      - IsFargate
      - RequiresCompatibilities: [FARGATE]
        NetworkMode: awsvpc
        Cpu: '256'
        Memory: '512'
        ContainerDefinitions: [{Name: app, Image: nginx}]
      - RequiresCompatibilities: [EC2]
        PlacementConstraints: [{Type: memberOf, Expression: 'attribute:ecs.instance-type =~ t3.*'}]
        ContainerDefinitions: [{Name: app, Image: nginx}]
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3048"]);
    let cel_findings = selected_findings(&cel, template, &["E3048"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 1, "only Fargate-compatible placement is unsupported: {rego_findings:?}");
    assert!(rego_findings[0].contains("PlacementInFargateBranch"));
}

#[test]
fn dynamodb_whole_properties_correlates_billing_mode_and_throughput() {
    let template = r#"
Conditions:
  OnDemand: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  InvalidDefaultBranch:
    Type: AWS::DynamoDB::Table
    Properties: !If
      - OnDemand
      - BillingMode: PAY_PER_REQUEST
      - {}
  ValidCorrelated:
    Type: AWS::DynamoDB::Table
    Properties: !If
      - OnDemand
      - BillingMode: PAY_PER_REQUEST
      - ProvisionedThroughput: {ReadCapacityUnits: 1, WriteCapacityUnits: 1}
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3639"]);
    let cel_findings = selected_findings(&cel, template, &["E3639"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 1, "only the defaulted branch without throughput is invalid: {rego_findings:?}");
    assert!(rego_findings[0].contains("InvalidDefaultBranch"));
}

#[test]
fn dynamodb_conditional_gsi_and_lsi_check_absent_worlds() {
    let template = r#"
Conditions:
  HasGSI: !Equals [!Ref AWS::Region, us-east-1]
  HasLSI: !Equals [!Ref AWS::Region, us-west-2]
Resources:
  ConditionalGSI:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: PAY_PER_REQUEST
      AttributeDefinitions:
        - {AttributeName: pk, AttributeType: S}
        - {AttributeName: gsi_key, AttributeType: S}
      KeySchema: [{AttributeName: pk, KeyType: HASH}]
      GlobalSecondaryIndexes: !If
        - HasGSI
        - - IndexName: by-gsi
            KeySchema: [{AttributeName: gsi_key, KeyType: HASH}]
            Projection: {ProjectionType: ALL}
        - !Ref AWS::NoValue
  ConditionalLSI:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: PAY_PER_REQUEST
      AttributeDefinitions:
        - {AttributeName: pk, AttributeType: S}
        - {AttributeName: sk, AttributeType: S}
        - {AttributeName: lsi_key, AttributeType: S}
      KeySchema:
        - {AttributeName: pk, KeyType: HASH}
        - {AttributeName: sk, KeyType: RANGE}
      LocalSecondaryIndexes: !If
        - HasLSI
        - - IndexName: by-lsi
            KeySchema:
              - {AttributeName: pk, KeyType: HASH}
              - {AttributeName: lsi_key, KeyType: RANGE}
            Projection: {ProjectionType: ALL}
        - !Ref AWS::NoValue
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3039"]);
    let cel_findings = selected_findings(&cel, template, &["E3039"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 2, "each absent-index world must expose its unused definition: {rego_findings:?}");
    assert!(rego_findings.iter().any(|finding| finding.contains("unused definitions: [gsi_key]")));
    assert!(rego_findings.iter().any(|finding| finding.contains("unused definitions: [lsi_key]")));
}

#[test]
fn tagging_follows_reachable_whole_properties_scenarios() {
    let template = r#"
Conditions:
  UseFirst: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  TaggedInBothWorlds:
    Type: AWS::S3::Bucket
    Properties: !If
      - UseFirst
      - Tags: [{Key: Name, Value: first}]
      - Tags: [{Key: Name, Value: second}]
  MissingInOneWorld:
    Type: AWS::S3::Bucket
    Properties: !If
      - UseFirst
      - Tags: [{Key: Name, Value: tagged}]
      - {}
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["I9040"]);
    let cel_findings = selected_findings(&cel, template, &["I9040"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 1, "only a reachable untagged world should be reported: {rego_findings:?}");
    assert!(rego_findings[0].contains("MissingInOneWorld"));
}

#[test]
fn snapstart_support_and_recommendations_respect_the_configured_region() {
    let template = include_str!("../../resources/templates/bad/E2530_I2530_snapstart_sourced_tables.yaml");
    let config = ValidateConfig {
        pseudo_parameter_overrides: PseudoParameterOverrides {
            region: Some("us-gov-west-1".to_string()),
            ..Default::default()
        },
        ..Default::default()
    };
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_config(&rego, template, &["E2530", "I2530"], config.clone());
    let cel_findings = selected_findings_with_config(&cel, template, &["E2530", "I2530"], config);

    assert_eq!(rego_findings, cel_findings, "SnapStart diagnostics must be identical in a configured region");
    assert_eq!(rego_findings.len(), 3, "expected one runtime and two region findings: {rego_findings:?}");
    assert!(rego_findings.iter().all(|finding| finding.starts_with("E2530|")));
    assert_eq!(rego_findings.iter().filter(|finding| finding.contains("not supported in region")).count(), 2);
    assert!(rego_findings.iter().any(|finding| finding.contains("not supported with runtime 'python3.8'")));
    assert!(rego_findings.iter().any(|finding| finding.contains("|RegionLimitedJava|Properties.SnapStart.ApplyOn|")));
}

#[test]
fn icmpv6_type_code_is_neither_ignored_nor_required() {
    let template = include_str!("../../resources/templates/good/sg_icmpv6_type_code.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["W3687", "E3687"]);
    let cel_findings = selected_findings(&cel, template, &["W3687", "E3687"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "ICMPv6 type/code must not be reported as ignored or missing: {rego_findings:?}");
}

#[test]
fn ports_are_ignored_only_for_protocols_other_than_tcp_udp_icmp_icmpv6() {
    let template = include_str!("../../resources/templates/bad/W3687_ports_ignored_by_protocol.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["W3687", "E3687"]);
    let cel_findings = selected_findings(&cel, template, &["W3687", "E3687"]);
    assert_eq!(rego_findings, cel_findings, "protocol/port diagnostics must be identical");
    let ignored: Vec<_> = rego_findings.iter().filter(|finding| finding.starts_with("W3687|")).collect();
    let required: Vec<_> = rego_findings.iter().filter(|finding| finding.starts_with("E3687|")).collect();
    assert_eq!(ignored.len(), 5, "esp, 50, -1, gre and the standalone esp rule ignore their ports: {ignored:?}");
    assert_eq!(required.len(), 3, "icmp, udp and the standalone tcp rule must state ports: {required:?}");
}

#[test]
fn application_load_balancer_subnet_minimum_covers_default_type_refs_and_mappings() {
    let template = include_str!("../../resources/templates/bad/E3680_alb_fewer_than_two_subnets.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3680"]);
    let cel_findings = selected_findings(&cel, template, &["E3680"]);
    assert_eq!(rego_findings, cel_findings, "subnet minimum diagnostics must be identical");
    assert_eq!(rego_findings.len(), 3, "one finding per under-provisioned load balancer: {rego_findings:?}");
    assert!(rego_findings.iter().any(|finding| finding.contains("|AlbDefaultTypeOneSubnet|Properties.Subnets|")));
    assert!(rego_findings.iter().any(|finding| finding.contains("|AlbExplicitTypeOneSubnet|Properties.Subnets|")));
    assert!(rego_findings.iter().any(|finding| finding.contains("|AlbOneSubnetMapping|Properties.SubnetMappings|")));
}

#[test]
fn subnet_minimum_skips_other_types_unknown_types_and_parameter_lists() {
    let template = include_str!("../../resources/templates/good/E3680_alb_subnet_counts.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3680"]);
    let cel_findings = selected_findings(&cel, template, &["E3680"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "no load balancer here is a provably under-provisioned ALB: {rego_findings:?}");
}

#[test]
fn inverted_port_range_is_reported_on_every_rule_form() {
    let template = include_str!("../../resources/templates/bad/E9002_inverted_port_range_egress_and_standalone.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E9002"]);
    let cel_findings = selected_findings(&cel, template, &["E9002"]);
    assert_eq!(rego_findings, cel_findings, "inverted range diagnostics must be identical");
    assert_eq!(rego_findings.len(), 3, "inline egress plus both standalone resources: {rego_findings:?}");
    assert!(rego_findings.iter().any(|finding| finding.contains("|SecurityGroup|Properties.SecurityGroupEgress.0|")));
    assert!(rego_findings.iter().any(|finding| finding.contains("|StandaloneIngressInverted|Properties.FromPort|")));
    assert!(rego_findings.iter().any(|finding| finding.contains("|StandaloneEgressInverted|Properties.FromPort|")));
}

#[test]
fn icmp_type_code_pairs_and_ascending_ranges_are_not_inverted() {
    let template = include_str!("../../resources/templates/good/E9002_port_range_exemptions.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E9002"]);
    let cel_findings = selected_findings(&cel, template, &["E9002"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "type/code pairs are not port ranges: {rego_findings:?}");
}

#[test]
fn empty_s3_lifecycle_object_size_ranges_are_reported_per_rule_for_both_bucket_types() {
    let template = include_str!("../../resources/templates/bad/E9015_s3_lifecycle_empty_object_size_range.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E9015"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E9015"]);
    assert_eq!(rego_findings, cel_findings, "empty size range diagnostics must be identical across engines");

    let fix = "Set ObjectSizeLessThan to a value greater than ObjectSizeGreaterThan";
    let expected_findings: Vec<String> = [
        ("Bucket", 0, 1000, 1000),
        ("Bucket", 2, 2048, 1024),
        ("Bucket", 3, 1000, 999),
        ("DirectoryBucket", 0, 1_048_576, 1_048_576),
        ("DirectoryBucket", 2, 10_485_760, 1_048_576),
    ]
    .iter()
    .map(|(resource, rule_index, greater_than, less_than)| {
        format!(
            "E9015|Error|{resource}|Properties.LifecycleConfiguration.Rules.{rule_index}.ObjectSizeLessThan|\
             ObjectSizeLessThan {less_than} must be greater than ObjectSizeGreaterThan {greater_than}|{fix}"
        )
    })
    .collect();
    assert_eq!(selected_findings(&rego, template, &["E9015"]), expected_findings);

    let expected_anchors = [
        "Bucket|Properties.LifecycleConfiguration.Rules.0.ObjectSizeLessThan|17:13",
        "Bucket|Properties.LifecycleConfiguration.Rules.2.ObjectSizeLessThan|27:13",
        "Bucket|Properties.LifecycleConfiguration.Rules.3.ObjectSizeLessThan|32:13",
        "DirectoryBucket|Properties.LifecycleConfiguration.Rules.0.ObjectSizeLessThan|44:13",
        "DirectoryBucket|Properties.LifecycleConfiguration.Rules.2.ObjectSizeLessThan|54:13",
    ];
    assert_eq!(selected_finding_anchors(&rego, template, &["E9015"]), expected_anchors);
    assert_eq!(selected_finding_anchors(&cel, template, &["E9015"]), expected_anchors);
}

#[test]
fn ascending_single_and_deployment_s3_lifecycle_object_sizes_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E9015_s3_lifecycle_object_size_ranges.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E9015"]);
    let cel_findings = selected_findings(&cel, template, &["E9015"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "no size range here is provably empty: {rego_findings:?}");
}

#[test]
fn out_of_order_s3_lifecycle_transitions_are_reported_at_the_later_class() {
    let template = include_str!("../../resources/templates/bad/E9016_s3_lifecycle_transition_out_of_order.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E9016", "E9017"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E9016", "E9017"]);
    assert_eq!(rego_findings, cel_findings, "transition order diagnostics must be identical across engines");

    let mut expected_findings: Vec<String> = [
        (0, 1, "GLACIER", 89, "STANDARD_IA", 90, 120),
        (1, 1, "ONEZONE_IA", 60, "INTELLIGENT_TIERING", 60, 61),
        (2, 1, "GLACIER", 99, "STANDARD_IA", 100, 130),
        (3, 0, "GLACIER", 89, "STANDARD_IA", 90, 120),
        (4, 1, "GLACIER", 89, "STANDARD_IA", 90, 120),
        (5, 1, "Glacier", 89, "STANDARD_IA", 90, 120),
    ]
    .iter()
    .map(|(rule_index, transition_index, later_class, later_days, earlier_class, earlier_days, earliest_valid_days)| {
        format!(
            "E9016|Error|Bucket|Properties.LifecycleConfiguration.Rules.{rule_index}.Transitions.{transition_index}.\
             TransitionInDays|\
             Transition to {later_class} at {later_days} days must come after the transition to {earlier_class} at \
             {earlier_days} days|Set TransitionInDays for {later_class} to at least {earliest_valid_days}"
        )
    })
    .collect();
    expected_findings.push(
        "E9016|Error|Bucket|Properties.LifecycleConfiguration.Rules.6.Transitions.1.TransitionDate|\
         Transition to GLACIER on 2035-02-28 must come after the transition to STANDARD_IA on 2035-03-01|\
         Set TransitionDate for GLACIER after 2035-03-01"
            .to_string(),
    );
    expected_findings.push(
        "E9016|Error|Bucket|Properties.LifecycleConfiguration.Rules.7.NoncurrentVersionTransitions.1.\
         TransitionInDays|\
         Transition to GLACIER at 89 days must come after the transition to STANDARD_IA at 90 days|\
         Set TransitionInDays for GLACIER to at least 120"
            .to_string(),
    );
    expected_findings.push(
        "E9016|Error|Bucket|Properties.LifecycleConfiguration.Rules.13.Transitions.1.TransitionDate|\
         Transition to GLACIER on 2035-03-01 must come after the transition to STANDARD_IA on 2035-03-01|\
         Set TransitionDate for GLACIER after 2035-03-01"
            .to_string(),
    );
    for rule_index in (8..=12).chain([14]) {
        expected_findings.push(format!(
            "E9016|Error|Bucket|Properties.LifecycleConfiguration.Rules.{rule_index}.Transitions.1.TransitionInDays|\
             Transition to GLACIER at 89 days must come after the transition to STANDARD_IA at 90 days|\
             Set TransitionInDays for GLACIER to at least 120"
        ));
    }
    expected_findings.sort();
    assert_eq!(selected_findings(&rego, template, &["E9016", "E9017"]), expected_findings);

    let mut expected_anchors = vec![
        "Bucket|Properties.LifecycleConfiguration.Rules.0.Transitions.1.TransitionInDays|20:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.1.Transitions.1.TransitionInDays|27:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.2.Transitions.1.TransitionInDays|34:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.3.Transitions.0.TransitionInDays|39:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.4.Transitions.1.TransitionInDays|49:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.5.Transitions.1.TransitionInDays|56:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.6.Transitions.1.TransitionDate|63:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.7.NoncurrentVersionTransitions.1.TransitionInDays|70:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.8.Transitions.1.TransitionInDays|77:48",
        "Bucket|Properties.LifecycleConfiguration.Rules.9.Transitions.1.TransitionInDays|86:19",
        "Bucket|Properties.LifecycleConfiguration.Rules.10.Transitions.1.TransitionInDays|95:19",
        "Bucket|Properties.LifecycleConfiguration.Rules.11.Transitions.1.TransitionInDays|108:19",
        "Bucket|Properties.LifecycleConfiguration.Rules.12.Transitions.1.TransitionInDays|116:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.13.Transitions.1.TransitionDate|128:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.14.Transitions.1.TransitionInDays|135:48",
    ];
    expected_anchors.sort();
    assert_eq!(selected_finding_anchors(&rego, template, &["E9016", "E9017"]), expected_anchors);
    assert_eq!(selected_finding_anchors(&cel, template, &["E9016", "E9017"]), expected_anchors);

    let expected_condition = Some(std::collections::HashMap::from([("IsProd".to_string(), true)]));
    for engine in [&rego as &dyn ValidationEngine, &cel as &dyn ValidationEngine] {
        let diagnostics = selected_diagnostics_with_config(engine, template, &["E9016"], ValidateConfig::default());
        let unrelated_sibling = diagnostics
            .iter()
            .find(|diagnostic| {
                diagnostic.property_path.as_deref()
                    == Some("Properties.LifecycleConfiguration.Rules.12.Transitions.1.TransitionInDays")
            })
            .expect("the unconditional pair beside a conditional sibling must be reported");
        assert_eq!(unrelated_sibling.condition_scenario, None);
        let conditional: Vec<&Diagnostic> =
            diagnostics.iter().filter(|diagnostic| diagnostic.condition_scenario.is_some()).collect();
        assert_eq!(conditional.len(), 5, "each invalid conditional shape must be reported: {conditional:?}");
        assert!(conditional.iter().all(|diagnostic| diagnostic.condition_scenario == expected_condition));
    }
}

#[test]
fn short_s3_lifecycle_storage_durations_are_reported_at_the_later_class() {
    let template =
        include_str!("../../resources/templates/bad/E9017_s3_lifecycle_transition_minimum_storage_duration.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E9016", "E9017"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E9016", "E9017"]);
    assert_eq!(rego_findings, cel_findings, "storage duration diagnostics must be identical across engines");

    let mut expected_findings: Vec<String> = [
        (0, "Transitions", "GLACIER", 59_i128, 30_i128, "STANDARD_IA", 30_i128),
        (1, "Transitions", "DEEP_ARCHIVE", 93, 90, "GLACIER_IR", 4),
        (2, "Transitions", "DEEP_ARCHIVE", 129, 30, "ONEZONE_IA", 100),
        (3, "Transitions", "DEEP_ARCHIVE", 189, 90, "GLACIER", 100),
        (4, "Transitions", "GLACIER", 59, 30, "STANDARD_IA", 30),
        (5, "Transitions", "INTELLIGENT_TIERING", 59, 30, "STANDARD_IA", 30),
        (6, "Transitions", "ONEZONE_IA", 59, 30, "STANDARD_IA", 30),
        (7, "Transitions", "GLACIER_IR", 59, 30, "STANDARD_IA", 30),
        (8, "Transitions", "DEEP_ARCHIVE", 189, 90, "Glacier", 100),
        (9, "NoncurrentVersionTransitions", "GLACIER", 59, 30, "STANDARD_IA", 30),
        (10, "Transitions", "DEEP_ARCHIVE", 40, 30, "STANDARD_IA", 30),
        (10, "Transitions", "GLACIER", 40, 30, "STANDARD_IA", 30),
        (11, "Transitions", "GLACIER", 59, 30, "STANDARD_IA", 30),
        (12, "Transitions", "DEEP_ARCHIVE", 59, 30, "STANDARD_IA", 30),
        (13, "Transitions", "GLACIER", 59, 30, "ONEZONE_IA", 30),
        (14, "Transitions", "GLACIER", 119, 90, "GLACIER_IR", 30),
    ]
    .iter()
    .map(|(rule_index, transitions_property, later_class, later_days, gap, earlier_class, earlier_days)| {
        format!(
            "E9017|Error|Bucket|Properties.LifecycleConfiguration.Rules.{rule_index}.{transitions_property}.1.\
             TransitionInDays|\
             Transition to {later_class} at {later_days} days must be at least {gap} days after the transition to \
             {earlier_class} at {earlier_days} days|Set TransitionInDays for {later_class} to at least {}",
            earlier_days + gap
        )
    })
    .collect();
    expected_findings.sort();
    assert_eq!(selected_findings(&rego, template, &["E9016", "E9017"]), expected_findings);

    let mut expected_anchors = vec![
        "Bucket|Properties.LifecycleConfiguration.Rules.0.Transitions.1.TransitionInDays|20:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.1.Transitions.1.TransitionInDays|27:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.2.Transitions.1.TransitionInDays|34:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.3.Transitions.1.TransitionInDays|41:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.4.Transitions.1.TransitionInDays|49:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.5.Transitions.1.TransitionInDays|56:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.6.Transitions.1.TransitionInDays|63:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.7.Transitions.1.TransitionInDays|70:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.8.Transitions.1.TransitionInDays|77:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.9.NoncurrentVersionTransitions.1.TransitionInDays|84:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.10.Transitions.1.TransitionInDays|91:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.10.Transitions.1.TransitionInDays|91:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.11.Transitions.1.TransitionInDays|98:48",
        "Bucket|Properties.LifecycleConfiguration.Rules.12.Transitions.1.TransitionInDays|105:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.13.Transitions.1.TransitionInDays|112:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.14.Transitions.1.TransitionInDays|119:17",
    ];
    expected_anchors.sort();
    assert_eq!(selected_finding_anchors(&rego, template, &["E9016", "E9017"]), expected_anchors);
    assert_eq!(selected_finding_anchors(&cel, template, &["E9016", "E9017"]), expected_anchors);

    for engine in [&rego as &dyn ValidationEngine, &cel as &dyn ValidationEngine] {
        let conditional: Vec<Diagnostic> =
            selected_diagnostics_with_config(engine, template, &["E9017"], ValidateConfig::default())
                .into_iter()
                .filter(|diagnostic| diagnostic.condition_scenario.is_some())
                .collect();
        assert_eq!(conditional.len(), 3, "each invalid conditional deployment must be reported: {conditional:?}");
        let prod = conditional
            .iter()
            .filter(|diagnostic| {
                diagnostic.condition_scenario.as_ref().and_then(|scenario| scenario.get("IsProd")) == Some(&true)
            })
            .count();
        let dev = conditional
            .iter()
            .filter(|diagnostic| {
                diagnostic.condition_scenario.as_ref().and_then(|scenario| scenario.get("IsProd")) == Some(&false)
            })
            .count();
        assert_eq!((prod, dev), (2, 1));
    }
}

#[test]
fn ordered_and_deployment_s3_lifecycle_transitions_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E9016_s3_lifecycle_transition_order.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E9016", "E9017"]);
    let cel_findings = selected_findings(&cel, template, &["E9016", "E9017"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "every transition here is in order: {rego_findings:?}");
}

#[test]
fn s3_lifecycle_parameter_overrides_are_validated_as_deployment_values() {
    let template = r#"
Parameters:
  ArchiveDays:
    Type: Number
    Default: 31
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      LifecycleConfiguration:
        Rules:
          - Id: ParameterDays
            Status: Enabled
            Transitions:
              - StorageClass: STANDARD_IA
                TransitionInDays: 30
              - StorageClass: GLACIER
                TransitionInDays: !Ref ArchiveDays
"#;
    let invalid_config = ValidateConfig {
        parameter_overrides: [("ArchiveDays".into(), "31".into())].into_iter().collect(),
        ..Default::default()
    };
    let valid_config = ValidateConfig {
        parameter_overrides: [("ArchiveDays".into(), "60".into())].into_iter().collect(),
        ..Default::default()
    };
    let (rego, cel) = engines();
    let rego_unresolved = selected_findings(&rego, template, &["E9016", "E9017"]);
    let cel_unresolved = selected_findings(&cel, template, &["E9016", "E9017"]);
    let rego_invalid = selected_findings_with_config(&rego, template, &["E9016", "E9017"], invalid_config.clone());
    let cel_invalid = selected_findings_with_config(&cel, template, &["E9016", "E9017"], invalid_config);
    let rego_valid = selected_findings_with_config(&rego, template, &["E9016", "E9017"], valid_config.clone());
    let cel_valid = selected_findings_with_config(&cel, template, &["E9016", "E9017"], valid_config);

    assert_eq!(rego_unresolved, cel_unresolved);
    assert!(rego_unresolved.is_empty(), "an unresolved parameter is not a deployment value: {rego_unresolved:?}");
    assert_eq!(rego_invalid, cel_invalid, "invalid overrides must match across engines");
    assert_eq!(rego_invalid.len(), 1, "the supplied short gap must be reported: {rego_invalid:?}");
    assert!(rego_invalid[0].starts_with("E9017|"));
    assert_eq!(rego_valid, cel_valid, "valid overrides must match across engines");
    assert!(rego_valid.is_empty(), "the supplied minimum gap is valid: {rego_valid:?}");
}

#[test]
fn s3_lifecycle_duration_arithmetic_handles_signed_64_bit_boundaries() {
    let template = r#"
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      LifecycleConfiguration:
        Rules:
          - Id: SyntheticShortGap
            Status: Enabled
            Transitions:
              - StorageClass: STANDARD_IA
                TransitionInDays: 9223372036854775797
              - StorageClass: GLACIER
                TransitionInDays: 9223372036854775807
          - Id: SyntheticExactGap
            Status: Enabled
            Transitions:
              - StorageClass: STANDARD_IA
                TransitionInDays: 9223372036854775777
              - StorageClass: GLACIER
                TransitionInDays: 9223372036854775807
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E9016", "E9017"]);
    let cel_findings = selected_findings(&cel, template, &["E9016", "E9017"]);

    assert_eq!(rego_findings, cel_findings, "boundary arithmetic must match across engines");
    assert_eq!(rego_findings.len(), 1, "only the synthetic ten-day gap must be reported: {rego_findings:?}");
    assert!(rego_findings[0].starts_with("E9017|"));
    assert!(rego_findings[0].contains("to at least 9223372036854775827"));
}

/// One rule whose STANDARD_IA transition at 1,000 days is followed by
/// `out_of_order_count` distinct GLACIER transitions scheduled before it.
fn s3_lifecycle_out_of_order_transition_list(out_of_order_count: usize) -> String {
    let out_of_order_transitions: String = (1..=out_of_order_count)
        .map(|days| format!("              - StorageClass: GLACIER\n                TransitionInDays: {days}\n"))
        .collect();
    format!(
        r#"
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      LifecycleConfiguration:
        Rules:
          - Id: LargeTransitionList
            Status: Enabled
            Transitions:
              - StorageClass: STANDARD_IA
                TransitionInDays: 1000
{out_of_order_transitions}"#
    )
}

fn s3_lifecycle_same_rank_transition_list(transition_count: usize) -> String {
    let transitions: String = (1..=transition_count)
        .map(|days| format!("              - StorageClass: GLACIER\n                TransitionInDays: {days}\n"))
        .collect();
    format!(
        r#"
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      LifecycleConfiguration:
        Rules:
          - Id: LargeSameRankList
            Status: Enabled
            Transitions:
{transitions}"#
    )
}

fn s3_lifecycle_out_of_order_date_transition_list(out_of_order_count: usize) -> String {
    let transitions: String = (0..out_of_order_count)
        .map(|offset| {
            format!(
                "              - StorageClass: GLACIER\n                TransitionDate: \"{:04}-01-01T00:00:00.000Z\"\n",
                1000 + offset
            )
        })
        .collect();
    format!(
        r#"
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      LifecycleConfiguration:
        Rules:
          - Id: LargeDateTransitionList
            Status: Enabled
            Transitions:
              - StorageClass: STANDARD_IA
                TransitionDate: "9999-01-01T00:00:00.000Z"
{transitions}"#
    )
}

fn s3_lifecycle_config_excluding(rule_ids: &[&str]) -> ValidateConfig {
    ValidateConfig {
        filters: FilterConfig::new(
            RuleFilterConfig::default(),
            RuleFilterConfig {
                ids: rule_ids.iter().map(|rule_id| (*rule_id).to_string()).collect(),
                ..Default::default()
            },
        ),
        ..Default::default()
    }
}

#[test]
fn s3_lifecycle_transition_list_at_pair_budget_is_fully_compared() {
    let template = s3_lifecycle_out_of_order_transition_list(256);
    let validator = SchemaValidator::default();
    let (rego, cel) = engines();

    for (engine_name, engine) in [("rego", &rego as &dyn ValidationEngine), ("cel", &cel as &dyn ValidationEngine)] {
        let report = validate_bytes(engine, &validator, template.as_bytes(), ValidateConfig::default()).unwrap();
        let out_of_order = report.diagnostics.iter().filter(|diagnostic| diagnostic.rule_id == "E9016").count();
        assert_eq!(out_of_order, 256, "{engine_name}: every pair within the comparison budget is checked");
        assert!(
            report.diagnostics.iter().all(|diagnostic| diagnostic.rule_id != "W9052"),
            "{engine_name}: no budget may be exhausted"
        );
    }
}

#[test]
fn same_rank_s3_lifecycle_transitions_do_not_consume_the_pair_budget() {
    let template = s3_lifecycle_same_rank_transition_list(300);
    let validator = SchemaValidator::default();
    let (rego, cel) = engines();

    for (engine_name, engine) in [("rego", &rego as &dyn ValidationEngine), ("cel", &cel as &dyn ValidationEngine)] {
        let report = validate_bytes(engine, &validator, template.as_bytes(), ValidateConfig::default()).unwrap();
        assert_eq!(report.status, ReportStatus::Ok, "{engine_name}: same-rank transitions need no pair analysis");
        assert!(
            report
                .diagnostics
                .iter()
                .all(|diagnostic| { !["E9016", "E9017", "W9052"].contains(&diagnostic.rule_id.as_str()) }),
            "{engine_name}: same-rank transitions must not produce order, duration, or budget findings"
        );
    }
}

#[test]
fn s3_lifecycle_transition_list_over_pair_budget_is_reported_as_incomplete_analysis() {
    let template = s3_lifecycle_out_of_order_transition_list(257);
    let validator = SchemaValidator::default();
    let (rego, cel) = engines();

    for (engine_name, engine) in [("rego", &rego as &dyn ValidationEngine), ("cel", &cel as &dyn ValidationEngine)] {
        let report = validate_bytes(engine, &validator, template.as_bytes(), ValidateConfig::default()).unwrap();
        let rule_ids: Vec<&str> = report
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.rule_id.as_str())
            .filter(|rule_id| ["E9016", "E9017", "W9052"].contains(rule_id))
            .collect();
        assert_eq!(
            rule_ids,
            ["W9052"],
            "{engine_name}: over-budget candidate pairs skip pairing and report the budget"
        );
        assert_eq!(report.status, ReportStatus::AnalysisIncomplete, "{engine_name}");
        let exhaustions = report.metadata.budget_exhaustions.expect("budget metadata must be present");
        assert!(
            exhaustions.iter().any(|record| record.kind == "transitionPairComparisons" && record.analysis_incomplete),
            "{engine_name}: {exhaustions:?}"
        );
    }
}

#[test]
fn suppressed_s3_lifecycle_transition_rules_do_not_consume_the_pair_budget() {
    let template = s3_lifecycle_out_of_order_transition_list(257);
    let validator = SchemaValidator::default();
    let (rego, cel) = engines();

    for (engine_name, engine) in [("rego", &rego as &dyn ValidationEngine), ("cel", &cel as &dyn ValidationEngine)] {
        let report =
            validate_bytes(engine, &validator, template.as_bytes(), s3_lifecycle_config_excluding(&["E9016", "E9017"]))
                .unwrap();
        assert_eq!(report.status, ReportStatus::Ok, "{engine_name}: filtered rules leave the analysis complete");
        assert!(
            report.metadata.budget_exhaustions.as_ref().is_none_or(|exhaustions| {
                exhaustions.iter().all(|record| record.kind != "transitionPairComparisons")
            }),
            "{engine_name}: a suppressed rule must not consume its work budget"
        );
    }
}

#[test]
fn active_order_rule_reports_pair_budget_when_minimum_duration_rule_is_suppressed() {
    let template = s3_lifecycle_out_of_order_transition_list(257);
    let validator = SchemaValidator::default();
    let (rego, cel) = engines();

    for (engine_name, engine) in [("rego", &rego as &dyn ValidationEngine), ("cel", &cel as &dyn ValidationEngine)] {
        let report =
            validate_bytes(engine, &validator, template.as_bytes(), s3_lifecycle_config_excluding(&["E9017"])).unwrap();
        assert_eq!(report.status, ReportStatus::AnalysisIncomplete, "{engine_name}");
        assert!(
            report.diagnostics.iter().any(|diagnostic| diagnostic.rule_id == "W9052"),
            "{engine_name}: active order validation must report its exhausted pair budget"
        );
    }
}

#[test]
fn suppressed_order_rule_does_not_budget_date_transitions_for_minimum_duration_rule() {
    let template = s3_lifecycle_out_of_order_date_transition_list(257);
    let validator = SchemaValidator::default();
    let (rego, cel) = engines();

    for (engine_name, engine) in [("rego", &rego as &dyn ValidationEngine), ("cel", &cel as &dyn ValidationEngine)] {
        let report =
            validate_bytes(engine, &validator, template.as_bytes(), s3_lifecycle_config_excluding(&["E9016"])).unwrap();
        assert_eq!(report.status, ReportStatus::Ok, "{engine_name}: E9017 does not analyze date transitions");
        assert!(
            report.metadata.budget_exhaustions.as_ref().is_none_or(|exhaustions| {
                exhaustions.iter().all(|record| record.kind != "transitionPairComparisons")
            }),
            "{engine_name}: suppressed date ordering must not consume the pair budget"
        );
    }
}

#[test]
fn s3_lifecycle_transition_dates_use_the_same_ascii_shape_in_both_engines() {
    let template = r#"
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      LifecycleConfiguration:
        Rules:
          - Id: UnicodeDate
            Status: Enabled
            Transitions:
              - StorageClass: STANDARD_IA
                TransitionDate: "２０３５-03-01T00:00:00.000Z"
              - StorageClass: GLACIER
                TransitionDate: "2035-02-28T00:00:00.000Z"
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E9016", "E9017"]);
    let cel_findings = selected_findings(&cel, template, &["E9016", "E9017"]);

    assert_eq!(rego_findings, cel_findings, "date shape handling must match across engines");
    assert!(rego_findings.is_empty(), "a non-ASCII date is not comparable by the ordering rule: {rego_findings:?}");
}

#[test]
fn s3_lifecycle_resource_condition_is_part_of_each_engine_scenario_witness() {
    let template = r#"
Parameters:
  Stage:
    Type: String
    AllowedValues: [prod, dev]
Conditions:
  IsProd: !Equals [!Ref Stage, prod]
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Condition: IsProd
    Properties:
      LifecycleConfiguration:
        Rules:
          - Id: ConditionalBucketOrder
            Status: Enabled
            Transitions:
              - StorageClass: STANDARD_IA
                TransitionInDays: 90
              - StorageClass: GLACIER
                TransitionInDays: 89
"#;
    let expected_scenario = Some(std::collections::HashMap::from([("IsProd".to_string(), true)]));
    let (rego, cel) = engines();

    for (engine_name, engine) in [("rego", &rego as &dyn ValidationEngine), ("cel", &cel as &dyn ValidationEngine)] {
        let diagnostics = selected_diagnostics_with_config(engine, template, &["E9016"], ValidateConfig::default());
        assert_eq!(diagnostics.len(), 1, "{engine_name}: the reachable invalid deployment must be reported once");
        assert_eq!(diagnostics[0].condition_scenario, expected_scenario, "{engine_name}: resource condition witness");
    }
}

#[test]
fn equivalent_condition_scenarios_select_the_same_witness_across_engines() {
    let template = r#"
Parameters:
  A:
    Type: String
    AllowedValues: [yes, no]
  B:
    Type: String
    AllowedValues: [yes, no]
Conditions:
  CondA: !Equals [!Ref A, yes]
  CondB: !Equals [!Ref B, yes]
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      LifecycleConfiguration:
        Rules:
          - Id: DuplicateConditionalFinding
            Status: Enabled
            Transitions:
              - StorageClass: STANDARD_IA
                TransitionInDays: !If [CondB, 90, !If [CondA, 90, 30]]
              - StorageClass: GLACIER
                TransitionInDays: 89
"#;
    let (rego, cel) = engines();
    let condition_scenarios = |engine: &dyn ValidationEngine| {
        let mut scenarios: Vec<Vec<(String, bool)>> =
            selected_diagnostics_with_config(engine, template, &["E9016", "E9017"], ValidateConfig::default())
                .into_iter()
                .map(|diagnostic| {
                    let mut scenario: Vec<(String, bool)> = diagnostic
                        .condition_scenario
                        .expect("each conditional finding must identify its deployment scenario")
                        .into_iter()
                        .collect();
                    scenario.sort();
                    scenario
                })
                .collect();
        scenarios.sort();
        scenarios
    };
    let expected = vec![vec![("CondA".to_string(), true), ("CondB".to_string(), false)]];
    let rego_scenarios = condition_scenarios(&rego);
    let cel_scenarios = condition_scenarios(&cel);

    assert_eq!(rego_scenarios, expected);
    assert_eq!(cel_scenarios, expected);
}

#[test]
fn empty_s3_storage_lens_group_ranges_are_reported_identically() {
    let template = include_str!("../../resources/templates/bad/E9018_s3_storage_lens_group_empty_ranges.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E9018"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E9018"]);
    assert_eq!(rego_findings, cel_findings, "E9018 diagnostics must be identical across engines");

    let expected_findings: Vec<String> = [
        ("AndEqualAgeGroup", "And.MatchObjectAge", "DaysGreaterThan", 30, "DaysLessThan", 30),
        ("EqualAgeGroup", "MatchObjectAge", "DaysGreaterThan", 30, "DaysLessThan", 30),
        ("InvertedSizeGroup", "MatchObjectSize", "BytesGreaterThan", 2048, "BytesLessThan", 1024),
        ("InvertedStringSizeGroup", "MatchObjectSize", "BytesGreaterThan", 1000, "BytesLessThan", 999),
        ("MinimumEqualAgeGroup", "MatchObjectAge", "DaysGreaterThan", 1, "DaysLessThan", 1),
        ("MixedTypeEqualSizeGroup", "MatchObjectSize", "BytesGreaterThan", 1024, "BytesLessThan", 1024),
        ("OrEqualSizeGroup", "Or.MatchObjectSize", "BytesGreaterThan", 1000, "BytesLessThan", 1000),
    ]
    .iter()
    .map(|(resource, filter, greater_than_name, greater_than, less_than_name, less_than)| {
        format!(
            "E9018|Error|{resource}|Properties.Filter.{filter}.{less_than_name}|\
             {less_than_name} {less_than} must be greater than {greater_than_name} {greater_than}|\
             Set {less_than_name} to a value greater than {greater_than_name}"
        )
    })
    .collect();
    assert_eq!(selected_findings(&rego, template, &["E9018"]), expected_findings);

    let expected_anchors = [
        "AndEqualAgeGroup|Properties.Filter.And.MatchObjectAge.DaysLessThan|58:13",
        "EqualAgeGroup|Properties.Filter.MatchObjectAge.DaysLessThan|15:11",
        "InvertedSizeGroup|Properties.Filter.MatchObjectSize.BytesLessThan|23:11",
        "InvertedStringSizeGroup|Properties.Filter.MatchObjectSize.BytesLessThan|31:11",
        "MinimumEqualAgeGroup|Properties.Filter.MatchObjectAge.DaysLessThan|39:11",
        "MixedTypeEqualSizeGroup|Properties.Filter.MatchObjectSize.BytesLessThan|47:11",
        "OrEqualSizeGroup|Properties.Filter.Or.MatchObjectSize.BytesLessThan|68:13",
    ];
    assert_eq!(selected_finding_anchors(&rego, template, &["E9018"]), expected_anchors);
    assert_eq!(selected_finding_anchors(&cel, template, &["E9018"]), expected_anchors);
}

#[test]
fn valid_s3_storage_lens_group_ranges_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E9018_s3_storage_lens_group_ranges.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E9018"]);
    let cel_findings = selected_findings(&cel, template, &["E9018"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "nothing here is provably invalid: {rego_findings:?}");
}

#[test]
fn s3_intelligent_tiering_deep_archive_not_after_archive_are_reported_identically() {
    let template =
        include_str!("../../resources/templates/bad/E9019_s3_intelligent_tiering_deep_archive_not_after_archive.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E9019"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E9019"]);
    assert_eq!(rego_findings, cel_findings, "E9019 diagnostics must be identical across engines");

    let fix = "Set DEEP_ARCHIVE_ACCESS Days to a value greater than ARCHIVE_ACCESS Days";
    let expected_findings: Vec<String> =
        [(0, 1, 180, 180), (1, 0, 200, 365), (2, 1, 200, 365), (3, 1, 730, 730), (4, 1, 365, 365), (5, 1, 180, 180)]
            .iter()
            .map(|(config_index, tiering_index, deep_archive_days, archive_days)| {
                format!(
                    "E9019|Error|Bucket|Properties.IntelligentTieringConfigurations.{config_index}.Tierings.\
                 {tiering_index}.Days|DEEP_ARCHIVE_ACCESS Days {deep_archive_days} must be greater than \
                 ARCHIVE_ACCESS Days {archive_days}|{fix}"
                )
            })
            .collect();
    assert_eq!(selected_findings(&rego, template, &["E9019"]), expected_findings);

    let expected_anchors = [
        "Bucket|Properties.IntelligentTieringConfigurations.0.Tierings.1.Days|18:15",
        "Bucket|Properties.IntelligentTieringConfigurations.1.Tierings.0.Days|23:15",
        "Bucket|Properties.IntelligentTieringConfigurations.2.Tierings.1.Days|32:15",
        "Bucket|Properties.IntelligentTieringConfigurations.3.Tierings.1.Days|39:15",
        "Bucket|Properties.IntelligentTieringConfigurations.4.Tierings.1.Days|46:15",
        "Bucket|Properties.IntelligentTieringConfigurations.5.Tierings.1.Days|54:15",
    ];
    assert_eq!(selected_finding_anchors(&rego, template, &["E9019"]), expected_anchors);
    assert_eq!(selected_finding_anchors(&cel, template, &["E9019"]), expected_anchors);
}

#[test]
fn valid_s3_intelligent_tiering_order_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E9019_s3_intelligent_tiering_order.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E9019"]);
    let cel_findings = selected_findings(&cel, template, &["E9019"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "nothing here is provably invalid: {rego_findings:?}");
}

#[test]
fn s3_replication_destinations_without_versioning_are_reported_identically() {
    let template =
        include_str!("../../resources/templates/bad/E9020_s3_replication_destination_without_versioning.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E9020"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E9020"]);
    assert_eq!(rego_findings, cel_findings, "E9020 diagnostics must be identical across engines");

    let expected_findings: Vec<String> = [
        (0, "UnversionedDestination", "has no VersioningConfiguration"),
        (1, "SuspendedDestination", "has versioning status Suspended"),
        (2, "TaggedDestination", "has no VersioningConfiguration"),
        (3, "UnversionedDestination", "has no VersioningConfiguration"),
        (4, "UnversionedDestination", "has no VersioningConfiguration"),
        (5, "UnversionedDestination", "has no VersioningConfiguration"),
        (6, "SuspendedDestination", "has versioning status Suspended"),
        (7, "UnversionedDestination", "has no VersioningConfiguration"),
    ]
    .iter()
    .map(|(rule_index, destination, reason)| {
        format!(
            "E9020|Error|SourceBucket|Properties.ReplicationConfiguration.Rules.{rule_index}.Destination.Bucket|\
             Replication destination bucket '{destination}' {reason}; S3 replicates only into a bucket with \
             versioning enabled|Set VersioningConfiguration.Status to Enabled on '{destination}'"
        )
    })
    .collect();
    assert_eq!(selected_findings(&rego, template, &["E9020"]), expected_findings);

    let expected_anchors = [
        "SourceBucket|Properties.ReplicationConfiguration.Rules.0.Destination.Bucket|43:15",
        "SourceBucket|Properties.ReplicationConfiguration.Rules.1.Destination.Bucket|48:15",
        "SourceBucket|Properties.ReplicationConfiguration.Rules.2.Destination.Bucket|53:15",
        "SourceBucket|Properties.ReplicationConfiguration.Rules.3.Destination.Bucket|58:15",
        "SourceBucket|Properties.ReplicationConfiguration.Rules.4.Destination.Bucket|65:15",
        "SourceBucket|Properties.ReplicationConfiguration.Rules.5.Destination.Bucket|71:15",
        "SourceBucket|Properties.ReplicationConfiguration.Rules.6.Destination.Bucket|76:15",
        "SourceBucket|Properties.ReplicationConfiguration.Rules.7.Destination.Bucket|81:15",
    ];
    assert_eq!(selected_finding_anchors(&rego, template, &["E9020"]), expected_anchors);
    assert_eq!(selected_finding_anchors(&cel, template, &["E9020"]), expected_anchors);
}

#[test]
fn valid_s3_replication_destination_versioning_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E9020_s3_replication_destination_versioning.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E9020"]);
    let cel_findings = selected_findings(&cel, template, &["E9020"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "nothing here is provably invalid: {rego_findings:?}");
}

#[test]
fn s3_replication_destinations_with_malformed_partitions_are_skipped_identically() {
    let template = r#"
Parameters:
  EmptyPartition:
    Type: String
    Default: ""
  ColonPartition:
    Type: String
    Default: "a:b"
Resources:
  Destination:
    Type: AWS::S3::Bucket
  SourceBucket:
    Type: AWS::S3::Bucket
    Properties:
      VersioningConfiguration:
        Status: Enabled
      ReplicationConfiguration:
        Role: arn:aws:iam::123456789012:role/replication
        Rules:
          - Id: EmptyPartitionSub
            Status: Enabled
            Destination:
              Bucket: !Sub "arn:${EmptyPartition}:s3:::${Destination}"
          - Id: ColonPartitionSub
            Status: Enabled
            Destination:
              Bucket: !Sub "arn:${ColonPartition}:s3:::${Destination}"
          - Id: EmptyPartitionJoin
            Status: Enabled
            Destination:
              Bucket: !Join ["", ["arn::s3:::", !Ref Destination]]
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E9020"]);
    let cel_findings = selected_findings(&cel, template, &["E9020"]);
    assert_eq!(rego_findings, cel_findings, "malformed partitions must be skipped by both engines");
    assert!(rego_findings.is_empty(), "a malformed ARN is not provably a template bucket: {rego_findings:?}");
}

#[test]
fn s3_replication_destination_shadowed_by_unused_sub_key_is_skipped_identically() {
    let template = r#"
Resources:
  Destination:
    Type: AWS::S3::Bucket
  SourceBucket:
    Type: AWS::S3::Bucket
    Properties:
      VersioningConfiguration:
        Status: Enabled
      ReplicationConfiguration:
        Role: arn:aws:iam::123456789012:role/replication
        Rules:
          - Id: ShadowedKey
            Status: Enabled
            Destination:
              Bucket: !Sub
                - "arn:aws:s3:::${Destination}"
                - Destination: !ImportValue ExternalDestinationName
                  Unused: !Ref Destination
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E9020"]);
    let cel_findings = selected_findings(&cel, template, &["E9020"]);
    assert_eq!(rego_findings, cel_findings, "the unused key must be ignored by both engines");
    assert!(rego_findings.is_empty(), "the placeholder is the imported name, not the bucket: {rego_findings:?}");
}

#[test]
fn s3_replication_destination_sub_variable_maps_are_skipped_identically() {
    let template = r#"
Resources:
  Destination:
    Type: AWS::S3::Bucket
  SourceBucket:
    Type: AWS::S3::Bucket
    Properties:
      VersioningConfiguration:
        Status: Enabled
      ReplicationConfiguration:
        Role: arn:aws:iam::123456789012:role/replication
        Rules:
          - Id: StringForm
            Status: Enabled
            Destination:
              Bucket: !Sub "arn:${AWS::Partition}:s3:::${Destination}"
          - Id: ShadowedNestedSub
            Status: Enabled
            Destination:
              Bucket: !Sub
                - "arn:${AWS::Partition}:s3:::${Destination}"
                - Destination: !Sub "${Destination}-backup"
          - Id: ShadowedSelectSplit
            Status: Enabled
            Destination:
              Bucket: !Sub
                - "arn:${AWS::Partition}:s3:::${Destination}"
                - Destination: !Select [0, !Split ["-", !Ref Destination]]
          - Id: ShadowedNestedJoin
            Status: Enabled
            Destination:
              Bucket: !Sub
                - "arn:${AWS::Partition}:s3:::${Destination}"
                - Destination: !Join ["", [!Ref Destination, "-backup"]]
          - Id: SelfNamedRef
            Status: Enabled
            Destination:
              Bucket: !Sub
                - "arn:${AWS::Partition}:s3:::${Destination}"
                - Destination: !Ref Destination
          - Id: SelfNamedNestedSub
            Status: Enabled
            Destination:
              Bucket: !Sub
                - "arn:${AWS::Partition}:s3:::${Destination}"
                - Destination: !Sub "${Destination}"
          - Id: EmptyMap
            Status: Enabled
            Destination:
              Bucket: !Sub ["arn:${AWS::Partition}:s3:::${Destination}", {}]
"#;
    let (rego, cel) = engines();
    let expected_anchors = ["SourceBucket|Properties.ReplicationConfiguration.Rules.0.Destination.Bucket|16:15"];
    assert_eq!(
        selected_finding_anchors(&rego, template, &["E9020"]),
        expected_anchors,
        "only the string form proves that the placeholder is the template bucket"
    );
    assert_eq!(selected_finding_anchors(&cel, template, &["E9020"]), expected_anchors);
}

#[test]
fn invalid_event_patterns_have_identical_precise_diagnostics() {
    let template = include_str!("../../resources/templates/bad/E9014_invalid_event_patterns.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E9014"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E9014"]);
    assert_eq!(rego_findings, cel_findings, "event pattern diagnostics must be identical across engines");
    let expected = [
        (
            "UnknownOperatorRule",
            "Properties.EventPattern.detail.name.0.startsWith",
            "'startsWith' in 'EventPattern.detail.name[0]' is not an event pattern operator",
        ),
        (
            "NumericComparisonRule",
            "Properties.EventPattern.detail.price.0.numeric.0",
            "'=>' in 'EventPattern.detail.price[0]' is not a numeric comparison operator",
        ),
        ("AnythingButNestedRule", "Properties.EventPattern.detail.state.0.anything-but.exists", "cannot use 'exists'"),
        ("PrefixNumberRule", "Properties.EventPattern.detail.code.0.prefix", "must be a string"),
        ("ExistsStringRule", "Properties.EventPattern.detail.error.0.exists", "must be true or false"),
        (
            "ConsecutiveWildcardRule",
            "Properties.EventPattern.detail.path.0.wildcard",
            "has consecutive wildcard characters",
        ),
        ("OrSingleBranchRule", "Properties.EventPattern.$or", "must contain at least 2 branch objects"),
        ("EmptyArrayRule", "Properties.EventPattern.source", "is an empty array"),
        ("ScalarValueStringRule", "Properties.EventPattern", "must be an array or an object"),
        ("MalformedJsonRule", "Properties.EventPattern", "EventPattern string is not valid JSON"),
        ("NonObjectJsonRule", "Properties.EventPattern", "EventPattern must be a JSON object"),
        ("InvalidPrefixObjectRule", "Properties.EventPattern.detail.name.0.prefix", "must be a string"),
        (
            "InvalidNumericShapeRule",
            "Properties.EventPattern.detail.price.0.numeric",
            "must contain two or four elements",
        ),
        (
            "EqualNumericBoundsRule",
            "Properties.EventPattern.detail.price.0.numeric",
            "must have a lower bound strictly less than its upper bound",
        ),
        (
            "AnythingButMixedValuesRule",
            "Properties.EventPattern.detail.state.0.anything-but",
            "cannot mix strings and numbers",
        ),
        ("WildcardNumberRule", "Properties.EventPattern.detail.path.0.wildcard", "must be a string"),
        (
            "InvalidWildcardEscapeRule",
            "Properties.EventPattern.detail.path.0.wildcard",
            "uses an unsupported escape sequence",
        ),
        ("InvalidCidrRule", "Properties.EventPattern.detail.address.0.cidr", "must be a valid IPv4 or IPv6 network"),
        ("InvalidEqualsIgnoreCaseRule", "Properties.EventPattern.detail.name.0.equals-ignore-case", "must be a string"),
        ("MultipleOperatorsRule", "Properties.EventPattern.detail.name.0", "must contain exactly one operator"),
        ("EmptyMatcherRule", "Properties.EventPattern.detail.name.0", "must contain exactly one operator"),
        ("OrWrongTypeRule", "Properties.EventPattern.$or", "must be an array of branch objects"),
        ("OrInvalidBranchRule", "Properties.EventPattern.$or.0", "must be an object"),
        (
            "OrReservedFieldRule",
            "Properties.EventPattern.$or.0.prefix",
            "is reserved and cannot be a field name inside $or",
        ),
        ("BareNullFieldRule", "Properties.EventPattern.detail", "must be an array or an object"),
        ("EmptyObjectRule", "Properties.EventPattern.detail", "must not be an empty object"),
        ("NestedMatchArrayRule", "Properties.EventPattern.source.0", "must be a scalar value or a matcher object"),
        ("ParameterWithInvalidSiblingRule", "Properties.EventPattern.detail.state", "is an empty array"),
        ("ScalarPseudoParameterRule", "Properties.EventPattern.source", "must be an array or an object"),
        (
            "PseudoNumericOperandRule",
            "Properties.EventPattern.detail.account.0.numeric.1",
            "must be a finite number whose decimal value is preserved as a 64-bit double",
        ),
        (
            "NestedNotificationArnsRule",
            "Properties.EventPattern.resources.0",
            "must be a scalar value or a matcher object",
        ),
        (
            "NotificationArnsPrefixRule",
            "Properties.EventPattern.detail.topic.0.prefix",
            "must be a string or an equals-ignore-case object containing one string",
        ),
        (
            "NonRepresentableNumericRule",
            "Properties.EventPattern.detail.price.0.numeric.1",
            "must be a finite number whose decimal value is preserved as a 64-bit double",
        ),
        ("NestedScalarArchive", "Properties.EventPattern.detail.a.b.c", "must be an array or an object"),
    ];
    assert_eq!(rego_findings.len(), expected.len(), "one finding per rejected pattern shape: {rego_findings:?}");
    assert!(
        rego_findings.iter().all(|finding| finding.contains("|Some(SourceSpan")),
        "every event pattern finding must carry a source span: {rego_findings:?}"
    );
    for (resource, property_path, message) in expected {
        let identity_prefix = format!("|{resource}|{property_path}|");
        assert!(
            rego_findings.iter().any(|finding| finding.contains(&identity_prefix) && finding.contains(message)),
            "missing {resource} finding: {rego_findings:?}"
        );
    }
}

#[test]
fn valid_and_unresolved_event_patterns_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E9014_valid_event_patterns.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E9014"]);
    let cel_findings = selected_findings(&cel, template, &["E9014"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(
        rego_findings.is_empty(),
        "valid and deployment-controlled event patterns must not be reported: {rego_findings:?}"
    );
}

#[test]
fn conditional_value_constraints_report_under_their_owning_rules() {
    let template = include_str!("../../resources/templates/bad/E3717_E3718_E3719_E3723_conditional_constraints.yaml");
    let (rego, cel) = engines();
    let rule_ids = ["E3717", "E3718", "E3719", "E3723"];
    let rego_findings = selected_findings(&rego, template, &rule_ids);
    let cel_findings = selected_findings(&cel, template, &rule_ids);
    assert_eq!(rego_findings, cel_findings, "conditional constraint diagnostics must be identical");
    assert!(
        rego_findings.iter().any(|finding| {
            finding.starts_with("E3717|")
                && finding.contains("|TimeoutWithoutCapacityProvider|Properties.Timeout|")
                && finding.contains("1801 exceeds maximum 1800 for a function without CapacityProviderConfig")
        }),
        "{rego_findings:?}"
    );
    assert!(
        rego_findings.iter().any(|finding| {
            finding.starts_with("E3718|")
                && finding.contains("|TokenAuthorizerTtlTooLong|Properties.AuthorizerResultTtlInSeconds|")
                && finding
                    .contains("4000 is greater than the maximum of 3600 when 'Type' is one of ['TOKEN', 'REQUEST']")
        }),
        "{rego_findings:?}"
    );
    assert!(
        rego_findings.iter().any(|finding| {
            finding.starts_with("E3719|")
                && finding.contains("|MysqlBackupRetentionTooLong|Properties.BackupRetentionPeriod|")
                && finding.contains("40 exceeds maximum 35 for a non-Aurora engine")
        }),
        "{rego_findings:?}"
    );
    assert!(
        rego_findings.iter().any(|finding| {
            finding.starts_with("E3723|")
                && finding.contains("|StageWithRelativeResourcePath|Properties.MethodSettings.0.ResourcePath|")
                && finding.contains("ResourcePath 'orders' must start with '/'")
        }),
        "{rego_findings:?}"
    );
    assert!(
        rego_findings.iter().all(|finding| !finding.contains("MethodSettings.1")),
        "an absolute path is valid: {rego_findings:?}"
    );
}

#[test]
fn conditional_value_constraints_stay_silent_within_limits_and_outside_their_condition() {
    let template = include_str!("../../resources/templates/good/conditional_constraints_within_limits.yaml");
    let (rego, cel) = engines();
    let rule_ids = ["E3717", "E3718", "E3719", "E3723", "E3031"];
    let rego_findings = selected_findings(&rego, template, &rule_ids);
    let cel_findings = selected_findings(&cel, template, &rule_ids);
    assert_eq!(rego_findings, cel_findings);
    assert!(
        rego_findings.is_empty(),
        "values within the conditional limits must not be reported, and a cluster member's retention period is \
         ignored rather than rejected: {rego_findings:?}"
    );
}

#[test]
fn lambda_timeout_boundary_and_serverless_limit_are_enforced() {
    let template = r#"
Transform: AWS::Serverless-2016-10-31
Resources:
  LambdaAtMaximum:
    Type: AWS::Lambda::Function
    Properties:
      Role: arn:aws:iam::123456789012:role/test-role
      Runtime: python3.12
      Handler: index.handler
      Code:
        S3Bucket: my-deployment-bucket
        S3Key: function.zip
      Timeout: 1800
  ServerlessFunctionAboveMaximum:
    Type: AWS::Serverless::Function
    Properties:
      Runtime: python3.12
      Handler: index.handler
      InlineCode: |
        def handler(event, context):
            return {}
      Timeout: 1801
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3717"]);
    let cel_findings = selected_findings(&cel, template, &["E3717"]);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 1, "only the Serverless function above 1800 is invalid: {rego_findings:?}");
    assert!(
        rego_findings[0].contains("|ServerlessFunctionAboveMaximum|Properties.Timeout|")
            && rego_findings[0].contains("1801 exceeds maximum 1800 for a function without CapacityProviderConfig"),
        "{rego_findings:?}"
    );
}

#[test]
fn custom_cognito_domain_must_be_a_fully_qualified_lowercase_name() {
    let template = include_str!("../../resources/templates/bad/E3031_cognito_user_pool_domain_pattern.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3031"]);
    let cel_findings = selected_findings(&cel, template, &["E3031"]);
    assert_eq!(rego_findings, cel_findings, "domain pattern diagnostics must be identical");
    assert!(rego_findings.iter().any(|finding| finding.contains("|CustomDomainWithoutDots|Properties.Domain|")));
    assert!(rego_findings.iter().any(|finding| finding.contains("|CustomDomainLeadingHyphen|Properties.Domain|")));
}

#[test]
fn valid_cognito_domains_of_either_kind_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E3031_cognito_user_pool_domain_pattern.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3031"]);
    let cel_findings = selected_findings(&cel, template, &["E3031"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "{rego_findings:?}");
}

#[test]
fn composite_key_reserved_username_and_monitoring_constraints_report_under_their_owners() {
    let template = include_str!("../../resources/templates/bad/E3032_E3002_E3689_conditional_constraints.yaml");
    let (rego, cel) = engines();
    let rule_ids = ["E3032", "E3002", "E3689"];
    let rego_findings = selected_findings(&rego, template, &rule_ids);
    let cel_findings = selected_findings(&cel, template, &rule_ids);
    assert_eq!(rego_findings, cel_findings, "conditional constraint diagnostics must be identical");
    let item_count: Vec<_> = rego_findings.iter().filter(|finding| finding.starts_with("E3032|")).collect();
    assert_eq!(item_count.len(), 4, "key schema and attribute definitions of both table kinds: {item_count:?}");
    assert!(item_count.iter().all(|finding| finding.contains("Array length 1 is below minimum 2")));
    assert!(
        rego_findings.iter().any(|finding| {
            finding.starts_with("E3002|")
                && finding.contains("|ClusterReservedMasterUsername|Properties.MasterUsername|")
                && finding.contains("'admin' must not be one of ['admin']")
        }),
        "{rego_findings:?}"
    );
    let monitoring: Vec<_> = rego_findings.iter().filter(|finding| finding.starts_with("E3689|")).collect();
    assert_eq!(monitoring.len(), 2, "a role without an interval and an interval without a role: {monitoring:?}");
    assert!(
        monitoring
            .iter()
            .any(|finding| finding.contains("|ClusterMonitoringRoleWithoutInterval|Properties.MonitoringInterval|"))
    );
    assert!(monitoring.iter().any(|finding| finding.contains("|ClusterIntervalWithoutMonitoringRole|Properties|")));
}

#[test]
fn composite_keys_other_engines_and_consistent_monitoring_are_not_reported() {
    let template =
        include_str!("../../resources/templates/good/conditional_constraints_composite_keys_and_monitoring.yaml");
    let (rego, cel) = engines();
    let rule_ids = ["E3032", "E3002", "E3689"];
    let rego_findings = selected_findings(&rego, template, &rule_ids);
    let cel_findings = selected_findings(&cel, template, &rule_ids);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "{rego_findings:?}");
}

#[test]
fn snapstart_without_version_is_reported_at_each_reachable_enabling_apply_on() {
    let template = include_str!("../../resources/templates/bad/W2530_snapstart_conditional_apply_on.yaml");
    let (rego, cel) = engines();
    assert_eq!(
        selected_findings_with_spans(&rego, template, &["W2530"]),
        selected_findings_with_spans(&cel, template, &["W2530"]),
        "SnapStart version findings must be identical, spans included"
    );

    let anchors = selected_finding_anchors(&rego, template, &["W2530"]);

    assert_eq!(
        anchors,
        [
            "ApplyOnBesideNoValue|Properties.SnapStart.ApplyOn|74:53",
            "ApplyOnFalseBranch|Properties.SnapStart.ApplyOn|63:40",
            "ApplyOnTrueBranch|Properties.SnapStart.ApplyOn|52:34",
            "EveryBranchEnables|Properties.SnapStart.ApplyOn|100:11",
            "EveryBranchEnables|Properties.SnapStart.ApplyOn|99:11",
            "PropertiesFalseBranch|Properties.SnapStart.ApplyOn|41:11",
            "PropertiesTrueBranch|Properties.SnapStart.ApplyOn|17:11",
            "SnapStartBesideNoValue|Properties.SnapStart.ApplyOn|87:11",
        ],
        "every reachable enabling value is reported once at its authored position"
    );
}

#[test]
fn snapstart_in_unreachable_or_published_scenarios_is_not_reported() {
    let template = include_str!("../../resources/templates/good/W2530_snapstart_unreachable_or_published.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["W2530"]);
    let cel_findings = selected_findings(&cel, template, &["W2530"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(
        rego_findings.is_empty(),
        "unreachable enabling branches and versions published alongside SnapStart must not be reported: {rego_findings:?}"
    );
}

#[test]
fn snapstart_requires_a_version_publishing_the_function_in_the_same_deployment() {
    let template = include_str!("../../resources/templates/bad/W2530_snapstart_version_not_coexisting.yaml");
    let (rego, cel) = engines();
    assert_eq!(
        selected_findings_with_spans(&rego, template, &["W2530"]),
        selected_findings_with_spans(&cel, template, &["W2530"]),
        "SnapStart version findings must be identical, spans included"
    );

    let anchors = selected_finding_anchors(&rego, template, &["W2530"]);

    assert_eq!(
        anchors,
        [
            "VersionInOtherEnvironment|Properties.SnapStart.ApplyOn|65:11",
            "VersionNamesOtherFunctionWhenEnabled|Properties.SnapStart.ApplyOn|82:34",
            "VersionOnlyDependsOnFunction|Properties.SnapStart.ApplyOn|32:9",
            "VersionOnlyDescribesFunction|Properties.SnapStart.ApplyOn|48:9",
        ],
        "a version publishes a function only through its FunctionName and only where it is created"
    );
}

#[test]
fn snapstart_version_published_from_conditional_version_properties_follows_the_branch() {
    let template = r#"
Conditions:
  IsUsEast1: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  Other:
    Type: AWS::Lambda::Function
    Properties:
      Runtime: python3.12
      Handler: index.handler
      Role: !Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/lambda
      Code: {S3Bucket: bucket, S3Key: code.zip}
  PublishedInEnablingBranch:
    Type: AWS::Lambda::Function
    Properties:
      Runtime: java21
      Handler: example.Handler
      Role: !Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/lambda
      Code: {S3Bucket: bucket, S3Key: code.zip}
      SnapStart: !If [IsUsEast1, {ApplyOn: PublishedVersions}, !Ref AWS::NoValue]
  PublishedInEnablingBranchVersion:
    Type: AWS::Lambda::Version
    Properties: !If
      - IsUsEast1
      - FunctionName: !Ref PublishedInEnablingBranch
      - FunctionName: !Ref Other
  PublishedOutsideEnablingBranch:
    Type: AWS::Lambda::Function
    Properties:
      Runtime: java21
      Handler: example.Handler
      Role: !Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/lambda
      Code: {S3Bucket: bucket, S3Key: code.zip}
      SnapStart: !If [IsUsEast1, {ApplyOn: PublishedVersions}, !Ref AWS::NoValue]
  PublishedOutsideEnablingBranchVersion:
    Type: AWS::Lambda::Version
    Properties: !If
      - IsUsEast1
      - FunctionName: !Ref Other
      - FunctionName: !Ref PublishedOutsideEnablingBranch
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["W2530"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["W2530"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(
        rego_findings.len(),
        1,
        "only the branch-mismatched version leaves SnapStart unpublished: {rego_findings:?}"
    );
    assert!(rego_findings[0].contains("|PublishedOutsideEnablingBranch|Properties.SnapStart.ApplyOn|"));
}

#[test]
fn snapstart_version_with_matching_explicit_function_name_is_attached() {
    let template = r#"
Resources:
  Named:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: snap-named
      Runtime: java21
      Handler: example.Handler
      Role: !Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/lambda
      Code: {S3Bucket: bucket, S3Key: code.zip}
      SnapStart: {ApplyOn: PublishedVersions}
  NamedVersion:
    Type: AWS::Lambda::Version
    DependsOn: Named
    Properties:
      FunctionName: snap-named
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["W2530"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["W2530"]);

    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "the matching explicit name publishes the function: {rego_findings:?}");
}

#[test]
fn route53_cname_identity_ignores_unrelated_record_scenarios() {
    let template = include_str!("../../resources/templates/bad/E3023_cname_projection_covering.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E3023"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E3023"]);

    assert_eq!(rego_findings, cel_findings, "Route53 diagnostics must be identical, spans included");
    assert_eq!(rego_findings.len(), 1, "the reachable CNAME at the zone apex must be reported: {rego_findings:?}");
    assert!(rego_findings[0].contains("|Record|Properties.Name|"));
    assert!(rego_findings[0].contains("must not match HostedZoneName"));
}

#[test]
fn fargate_missing_network_mode_ignores_ec2_only_placement_scenarios() {
    let template = include_str!("../../resources/templates/bad/E3048_fargate_projection_covering.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E3048"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E3048"]);

    assert_eq!(rego_findings, cel_findings, "Fargate diagnostics must be identical, spans included");
    assert_eq!(
        rego_findings.len(),
        1,
        "only the reachable Fargate deployment without NetworkMode must be reported: {rego_findings:?}"
    );
    assert!(rego_findings[0].contains("|Task|Properties|"));
    assert!(rego_findings[0].contains("NetworkMode to be specified as 'awsvpc'"));
}

#[test]
fn whole_properties_item_cardinality_preserves_nested_member_conditions() {
    let template = include_str!("../../resources/templates/bad/F3032_whole_properties_item_cardinality.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["F3032"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["F3032"]);

    assert_eq!(rego_findings, cel_findings, "schema diagnostics must be identical, spans included");
    assert_eq!(rego_findings.len(), 1, "the selected branch can contain seventeen subnets: {rego_findings:?}");
    assert!(rego_findings[0].contains("|Function|Properties.VpcConfig.SubnetIds|"));
    assert!(rego_findings[0].contains("expected maximum item count: 16, found: 17"));
    let anchors = selected_finding_anchors(&rego, template, &["F3032"]);
    assert_eq!(anchors, ["Function|Properties.VpcConfig.SubnetIds|89:13"]);
}

#[test]
fn route53_alias_checks_ignore_unrelated_property_scenarios() {
    let template = include_str!("../../resources/templates/bad/E3029_alias_projection_covering.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E3029", "I9002"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E3029", "I9002"]);

    assert_eq!(rego_findings, cel_findings, "Route53 alias diagnostics must be identical, spans included");
    assert_eq!(rego_findings.len(), 2, "both independent alias constraints must be reported: {rego_findings:?}");
    assert!(rego_findings.iter().all(|finding| !finding.starts_with("I9002|")), "{rego_findings:?}");
    assert!(rego_findings.iter().any(|finding| finding.contains("TTL must not be set when AliasTarget is specified")));
    assert!(rego_findings.iter().any(|finding| finding.contains("record type 'NS'")));
}

#[test]
fn rds_ignored_properties_have_single_rule_owner() {
    let template = include_str!("../../resources/templates/bad/W3688_snapshot_identifier_from_parameter.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["W3688", "W3689", "I9002"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["W3688", "W3689", "I9002"]);

    assert_eq!(rego_findings, cel_findings, "RDS ignored-property diagnostics must be identical, spans included");
    assert_eq!(rego_findings.len(), 3, "each ignored property must be reported once: {rego_findings:?}");
    assert!(rego_findings.iter().all(|finding| !finding.starts_with("I9002|")), "{rego_findings:?}");
}

#[test]
fn route53_record_checks_expand_members_independently() {
    let template = include_str!("../../resources/templates/bad/E3023_record_value_projection_covering.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E3023"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E3023"]);

    assert_eq!(rego_findings, cel_findings, "Route53 record diagnostics must be identical, spans included");
    assert_eq!(rego_findings.len(), 2, "both reachable record defects must be reported: {rego_findings:?}");
    assert!(rego_findings.iter().any(|finding| {
        finding.contains("|CnameCountRecord|Properties.ResourceRecords|")
            && finding.contains("at most 1 ResourceRecord")
    }));
    assert!(rego_findings.iter().any(|finding| {
        finding.contains("|AddressRecord|Properties.ResourceRecords.1|") && finding.contains("not a valid IPv4 address")
    }));
}

#[test]
fn route53_cname_record_count_reports_each_invalid_branch() {
    let template = include_str!("../../resources/templates/bad/E3023_cname_conditional_record_counts.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E3023"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E3023"]);

    assert_eq!(rego_findings, cel_findings, "conditional CNAME count diagnostics must match, spans included");
    assert_eq!(
        rego_findings.len(),
        3,
        "each invalid authored property location must be reported once: {rego_findings:?}"
    );
    assert_eq!(rego_findings.iter().filter(|finding| finding.contains("|ConditionalList|")).count(), 1);
    assert_eq!(rego_findings.iter().filter(|finding| finding.contains("|ConditionalProperties|")).count(), 2);
    assert!(rego_findings.iter().all(|finding| !finding.contains("|SingleRecordBranches|")));
}

#[test]
fn route53_recordset_group_checks_expand_members_independently() {
    let template = include_str!("../../resources/templates/bad/E3023_recordsetgroup_projection_covering.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E3023"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E3023"]);

    assert_eq!(rego_findings, cel_findings, "Route53 group diagnostics must be identical, spans included");
    assert_eq!(rego_findings.len(), 2, "both reachable group record defects must be reported: {rego_findings:?}");
    assert!(rego_findings.iter().any(|finding| {
        finding.contains("|CnameGroup|Properties.RecordSets.0.ResourceRecords|")
            && finding.contains("at most 1 ResourceRecord")
    }));
    assert!(rego_findings.iter().any(|finding| {
        finding.contains("|AddressGroup|Properties.RecordSets.0.ResourceRecords.1|")
            && finding.contains("not a valid IPv4 address")
    }));
}

#[test]
fn sqs_event_source_timeout_reports_every_reachable_defaulted_scenario() {
    let template = include_str!("../../resources/templates/bad/E3505_conditional_service_defaults.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3505"]);
    let cel_findings = selected_findings(&cel, template, &["E3505"]);

    assert_eq!(rego_findings, cel_findings, "timeout diagnostics must be identical across engines");
    assert_eq!(rego_findings.len(), 8, "every distinct reachable violation must be reported: {rego_findings:?}");
    for (queue, visibility, timeout) in [
        ("QueueAtOneSecond", 1, 3),
        ("QueueAtOneSecond", 1, 60),
        ("QueueAtServiceDefault", 30, 60),
        ("QueueAtServiceDefault", 30, 90),
        ("QueueWithConditionalTimeout", 10, 60),
        ("QueueWithConditionalProperties", 30, 60),
        ("QueueWithConditionalTransform", 10, 60),
        ("QueueWithNoValue", 30, 60),
    ] {
        let message =
            format!("Queue visibility timeout ({visibility}) is less than Function timeout ({timeout}) seconds");
        assert!(
            rego_findings.iter().any(|finding| finding.contains(queue) && finding.contains(&message)),
            "missing {queue} scenario {visibility} < {timeout}: {rego_findings:?}"
        );
    }
}

#[test]
fn sqs_event_source_timeout_checks_parameters_only_after_override() {
    let template = include_str!("../../resources/templates/good/E3505_unresolved_dynamic_and_covering.yaml");
    let (rego, cel) = engines();
    let rego_unresolved = selected_findings(&rego, template, &["E3505"]);
    let cel_unresolved = selected_findings(&cel, template, &["E3505"]);
    assert_eq!(rego_unresolved, cel_unresolved, "unresolved timeout handling must match across engines");
    assert!(rego_unresolved.is_empty(), "deployment-time parameter values must be skipped: {rego_unresolved:?}");

    let config = ValidateConfig {
        parameter_overrides: [
            ("QueueTimeout".into(), "10".into()),
            ("FunctionTimeout".into(), "60".into()),
            ("FunctionTimeoutWithDefault".into(), "60".into()),
        ]
        .into_iter()
        .collect(),
        ..Default::default()
    };
    let rego_overridden = selected_findings_with_config(&rego, template, &["E3505"], config.clone());
    let cel_overridden = selected_findings_with_config(&cel, template, &["E3505"], config);
    assert_eq!(rego_overridden, cel_overridden, "parameter override diagnostics must match across engines");
    assert_eq!(rego_overridden.len(), 3, "each invalid fixed deployment value must be reported: {rego_overridden:?}");
    for queue in ["UnresolvedQueue", "QueueAtOneSecond", "QueueAtTwentySeconds"] {
        assert!(
            rego_overridden.iter().any(|finding| finding.contains(queue)),
            "missing override finding for {queue}: {rego_overridden:?}"
        );
    }
}

#[test]
fn sqs_event_source_timeout_skips_mutually_exclusive_resources() {
    let template = r#"
Parameters:
  Stage:
    Type: String
    AllowedValues: [production, development]
Conditions:
  IsProduction: !Equals [!Ref Stage, production]
  IsDevelopment: !Equals [!Ref Stage, development]
Resources:
  Queue:
    Type: AWS::SQS::Queue
    Condition: IsProduction
    Properties:
      VisibilityTimeout: 10
  Function:
    Type: AWS::Lambda::Function
    Condition: IsDevelopment
    Properties:
      Runtime: python3.12
      Handler: index.handler
      Timeout: 60
      Role: !Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/role
      Code: {ZipFile: "def handler(event, context): pass"}
  Mapping:
    Type: AWS::Lambda::EventSourceMapping
    Condition: IsProduction
    Properties:
      FunctionName: !Ref Function
      EventSourceArn: !GetAtt Queue.Arn
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3505"]);
    let cel_findings = selected_findings(&cel, template, &["E3505"]);

    assert_eq!(rego_findings, cel_findings, "resource-condition reachability must match across engines");
    assert!(
        rego_findings.is_empty(),
        "mutually exclusive resources cannot form a timeout violation: {rego_findings:?}"
    );
}

#[test]
fn sqs_event_source_timeout_reports_jointly_reachable_conditioned_resources() {
    let template = r#"
Conditions:
  IsProduction: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  Queue:
    Type: AWS::SQS::Queue
    Condition: IsProduction
    Properties:
      VisibilityTimeout: 10
  Function:
    Type: AWS::Lambda::Function
    Condition: IsProduction
    Properties:
      Runtime: python3.12
      Handler: index.handler
      Timeout: 60
      Role: !Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/role
      Code: {ZipFile: "def handler(event, context): pass"}
  Mapping:
    Type: AWS::Lambda::EventSourceMapping
    Condition: IsProduction
    Properties:
      FunctionName: !Ref Function
      EventSourceArn: !GetAtt Queue.Arn
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3505"]);
    let cel_findings = selected_findings(&cel, template, &["E3505"]);

    assert_eq!(rego_findings, cel_findings, "resource-condition reachability must match across engines");
    assert_eq!(rego_findings.len(), 1, "the coexisting invalid resources must be reported: {rego_findings:?}");
    assert!(rego_findings[0].contains("|Queue|Properties.VisibilityTimeout|"));
}

#[test]
fn sqs_event_source_timeout_skips_only_macro_owned_scenarios() {
    let template = r#"
Parameters:
  Stage:
    Type: String
Conditions:
  IsProduction: !Equals [!Ref Stage, production]
Resources:
  CoveringQueue:
    Type: AWS::SQS::Queue
    Properties: !If
      - IsProduction
      - DelaySeconds: 0
        Fn::Transform:
          Name: AWS::Include
          Parameters: {Location: s3://example-bucket/queue-properties.yaml}
      - VisibilityTimeout: 900
  InvalidQueue:
    Type: AWS::SQS::Queue
    Properties: !If
      - IsProduction
      - DelaySeconds: 0
        Fn::Transform:
          Name: AWS::Include
          Parameters: {Location: s3://example-bucket/queue-properties.yaml}
      - VisibilityTimeout: 10
  ResourceMacroQueue:
    Type: AWS::SQS::Queue
    Fn::Transform:
      Name: AWS::Include
      Parameters: {Location: s3://example-bucket/queue-resource.yaml}
  SiblingMacroQueue:
    Type: AWS::SQS::Queue
    Properties:
      DelaySeconds: 0
      Fn::Transform:
        Name: AWS::Include
        Parameters: {Location: s3://example-bucket/queue-properties.yaml}
  MappingMacroQueue:
    Type: AWS::SQS::Queue
    Properties:
      VisibilityTimeout: 10
  QueueAtOneSecond:
    Type: AWS::SQS::Queue
    Properties:
      VisibilityTimeout: 1
  FunctionAtSixtySeconds:
    Type: AWS::Lambda::Function
    Properties:
      Runtime: python3.12
      Handler: index.handler
      Timeout: 60
      Role: !Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/role
      Code: {ZipFile: "def handler(event, context): pass"}
  ResourceMacroFunction:
    Type: AWS::Lambda::Function
    Fn::Transform:
      Name: AWS::Include
      Parameters: {Location: s3://example-bucket/function-resource.yaml}
    Properties:
      Runtime: python3.12
      Handler: index.handler
      Timeout: 60
      Role: !Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/role
      Code: {ZipFile: "def handler(event, context): pass"}
  ConditionalMacroFunction:
    Type: AWS::Lambda::Function
    Properties: !If
      - IsProduction
      - Fn::Transform:
          Name: AWS::Include
          Parameters: {Location: s3://example-bucket/function-properties.yaml}
      - Runtime: python3.12
        Handler: index.handler
        Timeout: 1
        Role: !Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/role
        Code: {ZipFile: "def handler(event, context): pass"}
  CoveringMapping:
    Type: AWS::Lambda::EventSourceMapping
    Properties:
      FunctionName: !Ref FunctionAtSixtySeconds
      EventSourceArn: !GetAtt CoveringQueue.Arn
  InvalidMapping:
    Type: AWS::Lambda::EventSourceMapping
    Properties:
      FunctionName: !Ref FunctionAtSixtySeconds
      EventSourceArn: !GetAtt InvalidQueue.Arn
  ResourceMacroMapping:
    Type: AWS::Lambda::EventSourceMapping
    Properties:
      FunctionName: !Ref FunctionAtSixtySeconds
      EventSourceArn: !GetAtt ResourceMacroQueue.Arn
  SiblingMacroQueueMapping:
    Type: AWS::Lambda::EventSourceMapping
    Properties:
      FunctionName: !Ref FunctionAtSixtySeconds
      EventSourceArn: !GetAtt SiblingMacroQueue.Arn
  FunctionMacroMapping:
    Type: AWS::Lambda::EventSourceMapping
    Properties:
      FunctionName: !Ref ConditionalMacroFunction
      EventSourceArn: !GetAtt QueueAtOneSecond.Arn
  ResourceMacroFunctionMapping:
    Type: AWS::Lambda::EventSourceMapping
    Properties:
      FunctionName: !Ref ResourceMacroFunction
      EventSourceArn: !GetAtt QueueAtOneSecond.Arn
  ResourceMacroOwnedMapping:
    Type: AWS::Lambda::EventSourceMapping
    Fn::Transform:
      Name: AWS::Include
      Parameters: {Location: s3://example-bucket/mapping-resource.yaml}
    Properties:
      FunctionName: !Ref FunctionAtSixtySeconds
      EventSourceArn: !GetAtt MappingMacroQueue.Arn
  PropertyMacroOwnedMapping:
    Type: AWS::Lambda::EventSourceMapping
    Properties:
      FunctionName: !Ref FunctionAtSixtySeconds
      EventSourceArn: !GetAtt MappingMacroQueue.Arn
      Fn::Transform:
        Name: AWS::Include
        Parameters: {Location: s3://example-bucket/mapping-properties.yaml}
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3505"]);
    let cel_findings = selected_findings(&cel, template, &["E3505"]);

    assert_eq!(rego_findings, cel_findings, "macro scenario handling must match across engines");
    assert_eq!(rego_findings.len(), 1, "only the known invalid sibling branch must be reported: {rego_findings:?}");
    assert!(rego_findings[0].contains("|InvalidQueue|Properties.VisibilityTimeout|"));
    assert!(rego_findings[0].contains("timeout (10) is less than Function timeout (60)"));
}

#[test]
fn sqs_event_source_timeout_deduplicates_identical_mappings() {
    let template = r#"
Resources:
  Queue:
    Type: AWS::SQS::Queue
    Properties:
      VisibilityTimeout: 10
  Function:
    Type: AWS::Lambda::Function
    Properties:
      Runtime: python3.12
      Handler: index.handler
      Timeout: 60
      Role: !Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/role
      Code: {ZipFile: "def handler(event, context): pass"}
  FirstMapping:
    Type: AWS::Lambda::EventSourceMapping
    Properties:
      FunctionName: !Ref Function
      EventSourceArn: !GetAtt Queue.Arn
  DuplicateMapping:
    Type: AWS::Lambda::EventSourceMapping
    Properties:
      FunctionName: !GetAtt Function.Arn
      EventSourceArn: !GetAtt Queue.Arn
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3505"]);
    let cel_findings = selected_findings(&cel, template, &["E3505"]);

    assert_eq!(rego_findings, cel_findings, "duplicate handling must match across engines");
    assert_eq!(rego_findings.len(), 1, "identical mappings must produce one timeout finding: {rego_findings:?}");
    assert!(rego_findings[0].contains("|Queue|Properties.VisibilityTimeout|"));
}

#[test]
fn sqs_event_source_timeout_parameter_override_selects_reachable_branch() {
    let template = r#"
Parameters:
  Stage:
    Type: String
    AllowedValues: [production, development]
Conditions:
  IsProduction: !Equals [!Ref Stage, production]
Resources:
  Queue:
    Type: AWS::SQS::Queue
    Properties:
      VisibilityTimeout: !If [IsProduction, 10, 900]
  Function:
    Type: AWS::Lambda::Function
    Properties:
      Runtime: python3.12
      Handler: index.handler
      Timeout: 60
      Role: !Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/role
      Code: {ZipFile: "def handler(event, context): pass"}
  Mapping:
    Type: AWS::Lambda::EventSourceMapping
    Properties:
      FunctionName: !Ref Function
      EventSourceArn: !GetAtt Queue.Arn
"#;
    let production_config = ValidateConfig {
        parameter_overrides: [("Stage".into(), "production".into())].into_iter().collect(),
        ..Default::default()
    };
    let development_config = ValidateConfig {
        parameter_overrides: [("Stage".into(), "development".into())].into_iter().collect(),
        ..Default::default()
    };
    let (rego, cel) = engines();
    let rego_production = selected_findings_with_config(&rego, template, &["E3505"], production_config.clone());
    let cel_production = selected_findings_with_config(&cel, template, &["E3505"], production_config);
    let rego_development = selected_findings_with_config(&rego, template, &["E3505"], development_config.clone());
    let cel_development = selected_findings_with_config(&cel, template, &["E3505"], development_config);

    assert_eq!(rego_production, cel_production, "production override diagnostics must match across engines");
    assert_eq!(rego_production.len(), 1, "the production branch violates the function timeout");
    assert_eq!(rego_development, cel_development, "development override diagnostics must match across engines");
    assert!(rego_development.is_empty(), "the development branch covers the function timeout");
}

#[test]
fn sqs_event_source_timeout_keeps_ssm_parameter_conditions_unresolved() {
    let template = r#"
Parameters:
  Stage:
    Type: AWS::SSM::Parameter::Value<String>
    Default: /application/stage
Conditions:
  IsProduction: !Equals [!Ref Stage, production]
Resources:
  Queue:
    Type: AWS::SQS::Queue
    Properties:
      VisibilityTimeout: !If [IsProduction, 10, 900]
  Function:
    Type: AWS::Lambda::Function
    Properties:
      Runtime: python3.12
      Handler: index.handler
      Timeout: 60
      Role: !Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/role
      Code: {ZipFile: "def handler(event, context): pass"}
  Mapping:
    Type: AWS::Lambda::EventSourceMapping
    Properties:
      FunctionName: !Ref Function
      EventSourceArn: !GetAtt Queue.Arn
"#;
    let config = ValidateConfig {
        parameter_overrides: [("Stage".into(), "/application/stage".into())].into_iter().collect(),
        ..Default::default()
    };
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_config(&rego, template, &["E3505"], config.clone());
    let cel_findings = selected_findings_with_config(&cel, template, &["E3505"], config);

    assert_eq!(rego_findings, cel_findings, "SSM-backed condition handling must match across engines");
    assert_eq!(
        rego_findings.len(),
        1,
        "the override is a lookup name, so the production branch remains reachable: {rego_findings:?}"
    );
}
#[test]
fn conditional_nested_required_properties_are_checked_per_reachable_scenario() {
    let template = include_str!("../../resources/templates/bad/F3003_conditional_nested_required.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_finding_anchors(&rego, template, &["F3003"]);
    let cel_findings = selected_finding_anchors(&cel, template, &["F3003"]);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 4, "every missing nested child must be reported: {rego_findings:?}");
    assert!(rego_findings.iter().any(|finding| finding.starts_with("ConditionalObject|Properties.EphemeralStorage|")));
    assert!(rego_findings.iter().any(|finding| finding.starts_with("ConditionalChild|Properties.EphemeralStorage|")));
    assert!(
        rego_findings.iter().any(|finding| finding.starts_with("UnconditionalNoValue|Properties.EphemeralStorage|"))
    );
    assert!(
        rego_findings
            .iter()
            .any(|finding| { finding.starts_with("ConditionalChildNoValueTrue|Properties.EphemeralStorage|") })
    );
    assert!(rego_findings.iter().all(|finding| !finding.starts_with("OptionalObjectControl|")));
}

#[test]
fn ordinary_parameter_defaults_warn_without_fatal_schema_contradictions() {
    let template = include_str!("../../resources/templates/bad/W1030_parameter_default_constraints.yaml");
    let rule_ids = ["W1030", "W1032", "W1035", "W3030", "F3030", "F3031", "F3033", "F3034"];
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &rule_ids);
    let cel_findings = selected_findings(&cel, template, &rule_ids);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(
        rego_findings.len(),
        19,
        "each invalid candidate or composed output must be reported: {rego_findings:?}"
    );
    assert_eq!(rego_findings.iter().filter(|finding| finding.starts_with("W1030|")).count(), 16);
    assert_eq!(rego_findings.iter().filter(|finding| finding.starts_with("W1032|")).count(), 1);
    assert_eq!(rego_findings.iter().filter(|finding| finding.starts_with("W1035|")).count(), 2);
    assert_eq!(
        selected_finding_anchors(&rego, template, &["W1035"]),
        ["|Parameters/InvalidRetentionDays/Default|20:40", "|Parameters/Timeout/Default|12:27",]
    );
    for path in [
        "Parameters/BadPattern/Default",
        "Properties.FunctionName",
        "Properties.Description",
        "Parameters/BadPackageType/Default",
        "Parameters/Timeout/Default",
        "Parameters/SmallStorage/Default",
        "Properties.Tags.0.Key",
        "Parameters/AllowedPackage/AllowedValues/1",
        "Parameters/AllowedArchitecture/AllowedValues/1",
    ] {
        assert!(rego_findings.iter().any(|finding| finding.contains(path)));
    }
}

#[test]
fn parameter_override_replaces_an_invalid_default_for_destination_constraints() {
    let template = include_str!("../../resources/templates/bad/W1030_parameter_default_constraints.yaml");
    let config = ValidateConfig {
        parameter_overrides: [("BadPattern".to_string(), "valid-name".to_string())].into(),
        ..ValidateConfig::default()
    };
    let (rego, cel) = engines();
    let rule_ids = ["W1030", "W1032", "W1035"];
    let rego_findings = selected_findings_with_config(&rego, template, &rule_ids, config.clone());
    let cel_findings = selected_findings_with_config(&cel, template, &rule_ids, config);

    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.iter().all(|finding| !finding.contains("BadPattern")));
    assert_eq!(
        rego_findings.len(),
        17,
        "only both overridden-default consumer warnings must disappear: {rego_findings:?}"
    );
}

#[test]
fn composed_parameter_values_use_their_intrinsic_rule_ids() {
    let template = r#"
Parameters:
  Name: {Type: String, Default: 'bad name'}
  Retention: {Type: Number, Default: 1024}
  OtherRetention: {Type: Number, Default: 7}
  Environment: {Type: String, AllowedValues: [development], Default: development}
Mappings:
  PackageTypes:
    development: {Value: Jar}
Resources:
  Substituted:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub '${Name}-bucket'
  Joined:
    Type: AWS::Lambda::Function
    Properties:
      PackageType: !Join ['', [!Ref Name]]
      Role: !Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/example
      Runtime: python3.12
      Handler: index.handler
      Code: {ZipFile: x}
  NestedSubJoined:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Join ['', [!Sub '${Name}', '-bucket']]
  NestedSelectJoined:
    Type: AWS::Lambda::Function
    Properties:
      PackageType: !Join ['', [!Select [0, [!Ref Name]]]]
      Role: !Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/example
      Runtime: python3.12
      Handler: index.handler
      Code: {ZipFile: x}
  Mapped:
    Type: AWS::Lambda::Function
    Properties:
      PackageType: !FindInMap [PackageTypes, !Ref Environment, Value]
      Role: !Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/example
      Runtime: python3.12
      Handler: index.handler
      Code: {ZipFile: x}
  Selected:
    Type: AWS::Logs::LogGroup
    Properties:
      RetentionInDays: !Select [0, [!Select [0, [!Ref Retention]], 7]]
  SelectedSecondParameter:
    Type: AWS::Logs::LogGroup
    Properties:
      RetentionInDays: !Select [1, [!Ref OtherRetention, !Ref Retention]]
"#;
    let rule_ids = ["W1030", "W1031", "W1032", "W1034", "W1035"];
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &rule_ids);
    let cel_findings = selected_findings(&cel, template, &rule_ids);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 7, "each composed value must use its outer intrinsic rule: {rego_findings:?}");
    assert_eq!(rego_findings.iter().filter(|finding| finding.starts_with("W1031|")).count(), 1);
    assert_eq!(rego_findings.iter().filter(|finding| finding.starts_with("W1032|")).count(), 3);
    assert_eq!(rego_findings.iter().filter(|finding| finding.starts_with("W1034|")).count(), 1);
    assert_eq!(rego_findings.iter().filter(|finding| finding.starts_with("W1035|")).count(), 2);
    assert!(
        rego_findings
            .iter()
            .filter(|finding| finding.starts_with("W1035|"))
            .all(|finding| finding.contains("|Parameters/Retention/Default|"))
    );
    assert!(rego_findings.iter().all(|finding| !finding.starts_with("W1030|")));
}

#[test]
fn composed_parameter_checks_stay_with_their_conditional_branch() {
    let template = r#"
Parameters:
  Environment: {Type: String, AllowedValues: [development, production], Default: development}
  ValidPackage: {Type: String, Default: Zip}
  InvalidPackage: {Type: String, Default: Jar}
Conditions:
  Production: !Equals [!Ref Environment, production]
Resources:
  LiteralAndSub:
    Type: AWS::Lambda::Function
    Properties:
      PackageType: !If [Production, Jar, !Sub '${ValidPackage}']
      Role: !Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/example
      Runtime: python3.12
      Handler: index.handler
      Code: {ZipFile: x}
  DifferentCompositions:
    Type: AWS::Lambda::Function
    Properties:
      PackageType: !If [Production, !Join ['', [!Ref InvalidPackage]], !Sub '${InvalidPackage}']
      Role: !Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/example
      Runtime: python3.12
      Handler: index.handler
      Code: {ZipFile: x}
  RefAndComposition:
    Type: AWS::Lambda::Function
    Properties:
      PackageType: !If [Production, !Ref InvalidPackage, !Join ['', [!Ref InvalidPackage]]]
      Role: !Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/example
      Runtime: python3.12
      Handler: index.handler
      Code: {ZipFile: x}
"#;
    let rule_ids = ["W1030", "W1031", "W1032"];
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &rule_ids);
    let cel_findings = selected_findings(&cel, template, &rule_ids);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 4, "only parameter-dependent invalid branches must warn: {rego_findings:?}");
    assert!(rego_findings.iter().all(|finding| !finding.contains("|LiteralAndSub|")));
    assert_eq!(rego_findings.iter().filter(|finding| finding.contains("|DifferentCompositions|")).count(), 2);
    assert!(rego_findings.iter().any(|finding| finding.starts_with("W1031|")));
    assert_eq!(rego_findings.iter().filter(|finding| finding.starts_with("W1032|")).count(), 2);
    assert!(rego_findings.iter().any(|finding| finding.starts_with("W1030|")));
}

#[test]
fn composed_ssm_parameter_paths_remain_deployment_time_values() {
    let template = r#"
Parameters:
  Prefix:
    Type: AWS::SSM::Parameter::Value<String>
    Default: /organization/application/bucket-prefix
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub '${Prefix}-data'
"#;
    let rule_ids = ["W1030", "W1031", "F3031"];
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &rule_ids);
    let cel_findings = selected_findings(&cel, template, &rule_ids);

    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "an SSM path is not the deployment-time parameter value: {rego_findings:?}");
}

#[test]
fn specialized_parameter_checks_preserve_independent_schema_constraints() {
    let template = r#"
Parameters:
  Value:
    Type: String
    Default: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
Resources:
  LaunchConfiguration:
    Type: AWS::AutoScaling::LaunchConfiguration
    Properties:
      ImageId: !Ref Value
      InstanceType: t3.micro
  Endpoint:
    Type: AWS::S3Outposts::Endpoint
    Properties:
      OutpostId: op-01234567890123456
      SecurityGroupId: sg-01234567890123456
      SubnetId: subnet-01234567890123456
      CidrBlock: !Ref Value
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["W1030"]);
    let cel_findings = selected_findings(&cel, template, &["W1030"]);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 4, "format and maximum-length violations must both be reported: {rego_findings:?}");
    assert!(rego_findings.iter().any(|finding| finding.contains("above maximum 255")));
    assert!(rego_findings.iter().any(|finding| finding.contains("above maximum 20")));
    assert!(rego_findings.iter().any(|finding| finding.contains("AWS::EC2::Image.Id")));
    assert!(rego_findings.iter().any(|finding| finding.contains("ipv4-network")));
}

#[test]
fn duplicate_tag_keys_are_reported_independently_of_values() {
    let template = include_str!("../../resources/templates/bad/E3024_duplicate_tag_keys.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3024"]);
    let cel_findings = selected_findings(&cel, template, &["E3024"]);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 9, "duplicate and conditionally missing keys must all be reported");
    for resource in [
        "DifferentValues",
        "EqualValues",
        "ConditionalValues",
        "ConditionalKey",
        "SameParameterKey",
        "ConditionalTagList",
        "SameGetAttKey",
    ] {
        assert!(rego_findings.iter().any(|finding| finding.contains(&format!("|{resource}|Properties.Tags|"))));
    }
    assert_eq!(
        rego_findings.iter().filter(|finding| finding.contains("|ConditionalMissingKeys|Properties.Tags.")).count(),
        2
    );
    for resource in [
        "DistinctKeys",
        "MutuallyExclusiveTags",
        "CustomResourceControl",
        "ParameterAndLiteralControl",
        "DifferentParametersControl",
        "PseudoAndLiteralControl",
        "DifferentGetAttTargetsControl",
    ] {
        assert!(rego_findings.iter().all(|finding| !finding.contains(&format!("|{resource}|"))));
    }
}

#[test]
fn whole_properties_nested_unreachable_branches_keep_authored_paths_and_spans() {
    let template = include_str!("../../resources/templates/bad/W1028_whole_properties_nested_branch.yaml");
    let (rego, cel) = engines();
    let expected = [
        "Bucket|Properties.Fn::If.1.BucketName.Fn::If.2|12:57".to_string(),
        "Bucket|Properties.Fn::If.2.BucketName.Fn::If.1|13:38".to_string(),
    ];
    let rego_findings = selected_finding_anchors(&rego, template, &["W1028"]);
    let cel_findings = selected_finding_anchors(&cel, template, &["W1028"]);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings, expected);
}

#[test]
fn scenario_product_covering_is_reported_as_incomplete_analysis() {
    let template = include_str!("../../resources/templates/bad/W9052_scenario_product_covering.yaml");
    let validator = SchemaValidator::default();
    let (rego, cel) = engines();
    let rego_report = validate_bytes(&rego, &validator, template.as_bytes(), ValidateConfig::default()).unwrap();
    let cel_report = validate_bytes(&cel, &validator, template.as_bytes(), ValidateConfig::default()).unwrap();

    assert_eq!(rego_report.status, ReportStatus::AnalysisIncomplete);
    assert_eq!(cel_report.status, ReportStatus::AnalysisIncomplete);
    let rego_warning = rego_report.diagnostics.iter().filter(|diagnostic| diagnostic.rule_id == "W9052").count();
    let cel_warning = cel_report.diagnostics.iter().filter(|diagnostic| diagnostic.rule_id == "W9052").count();
    assert_eq!(rego_warning, 1);
    assert_eq!(cel_warning, 1);
    let exhaustions = rego_report.metadata.budget_exhaustions.expect("covering metadata must be present");
    assert!(exhaustions.iter().any(|record| record.kind == "scenarioProductCovering" && record.analysis_incomplete));
}

#[test]
fn parameter_default_fragments_are_not_checked_as_whole_property_values() {
    let template = r#"
Parameters:
  Prefix: {Type: String, Default: ''}
  Suffix: {Type: String, Default: suffix}
Resources:
  Joined:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: !Join ['', [!Ref Prefix, function]]
      Runtime: python3.12
      Handler: index.handler
      Role: arn:aws:iam::123456789012:role/example
      Code: {ZipFile: x}
  Substituted:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: !Sub '${Prefix}function'
      Runtime: python3.12
      Handler: index.handler
      Role: arn:aws:iam::123456789012:role/example
      Code: {ZipFile: x}
  Selected:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: !Join ['-', [function, !Select [0, [!Ref Suffix]]]]
      Runtime: python3.12
      Handler: index.handler
      Role: arn:aws:iam::123456789012:role/example
      Code: {ZipFile: x}
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["W1030"]);
    let cel_findings = selected_findings(&cel, template, &["W1030"]);

    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "a parameter fragment is not the destination property value");
}

#[test]
fn whole_properties_mapping_branch_unreachable_span_uses_first_authored_key() {
    let template = include_str!("../../resources/templates/good/W2530_snapstart_unreachable_or_published.yaml");
    let (rego, cel) = engines();
    let rego_anchors = selected_finding_anchors(&rego, template, &["W1028"]);
    let cel_anchors = selected_finding_anchors(&cel, template, &["W1028"]);

    assert_eq!(rego_anchors, cel_anchors);
    assert!(
        rego_anchors
            .iter()
            .any(|anchor| { anchor == "PropertiesBranchExcludedByResourceCondition|Properties.Fn::If.2|19:9" }),
        "the unreachable mapping branch must anchor at its first authored property: {rego_anchors:?}"
    );
}

#[test]
fn aws_no_value_does_not_defer_a_container_type_violation() {
    let template = include_str!("../../resources/templates/bad/F3012_novalue_container_type.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["F3012"]);
    let cel_findings = selected_findings(&cel, template, &["F3012"]);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 1, "the surviving list remains the wrong type: {rego_findings:?}");
    assert!(rego_findings[0].contains("|Function|Properties.MemorySize|"));
}

#[test]
fn non_object_intrinsic_items_do_not_emit_nested_required_findings() {
    let template = r#"
Resources:
  SplitIngress:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: example
      SecurityGroupIngress: !Split [',', 'first,second']
  AvailabilityZoneIngress:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: example
      SecurityGroupIngress: !GetAZs ''
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["F3003"]);
    let cel_findings = selected_findings(&cel, template, &["F3003"]);

    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "required object members do not apply to scalar list items");
}

#[test]
fn lambda_log_levels_reject_text_for_lambda_and_serverless_functions() {
    let template = include_str!("../../resources/templates/bad/E3696_lambda_log_levels_require_json.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3696"]);
    let cel_findings = selected_findings(&cel, template, &["E3696"]);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 6, "each expected log-level conflict must be reported");
    for (resource_id, level_property) in [
        ("ApplicationText", "ApplicationLogLevel"),
        ("SystemText", "SystemLogLevel"),
        ("BothLevelsText", "ApplicationLogLevel"),
        ("ConditionalLevel", "SystemLogLevel"),
        ("ServerlessApplicationText", "ApplicationLogLevel"),
        ("ServerlessSystemText", "SystemLogLevel"),
    ] {
        assert!(
            rego_findings
                .iter()
                .any(|finding| finding.contains(&format!("|{resource_id}|Properties.LoggingConfig.{level_property}|"))),
            "missing finding for {resource_id}: {rego_findings:?}"
        );
    }
}

#[test]
fn lambda_log_levels_allow_non_text_configurations() {
    let template = include_str!("../../resources/templates/good/E3696_lambda_log_levels_json.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3696"]);
    let cel_findings = selected_findings(&cel, template, &["E3696"]);

    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "non-text logging configurations must not be reported: {rego_findings:?}");
}

#[test]
fn sns_lambda_subscription_accepts_lambda_alias_endpoint() {
    let template = include_str!("../../resources/templates/good/W3694_sns_lambda_alias_endpoint.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["W3694"]);
    let cel_findings = selected_findings(&cel, template, &["W3694"]);

    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "a Lambda alias is a valid lambda endpoint: {rego_findings:?}");
}

#[test]
fn sns_lambda_subscription_rejects_sqs_queue_endpoint() {
    let template = r#"
Resources:
  Topic:
    Type: AWS::SNS::Topic
  Queue:
    Type: AWS::SQS::Queue
  QueueSubscription:
    Type: AWS::SNS::Subscription
    Properties:
      Endpoint: !GetAtt Queue.Arn
      Protocol: lambda
      TopicArn: !Ref Topic
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["W3694"]);
    let cel_findings = selected_findings(&cel, template, &["W3694"]);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(
        rego_findings,
        vec![
            "W3694|Warn|QueueSubscription|Properties.Endpoint|Endpoint references 'Queue' (type 'AWS::SQS::Queue') \
             but Protocol 'lambda' expects a Lambda Function|"
                .to_string()
        ]
    );
}

#[test]
fn lambda_log_level_validation_ignores_conditional_properties_in_both_branch_orders() {
    let template = r#"
Parameters:
  Environment:
    Type: String
    AllowedValues: [development, production]
Conditions:
  IsProduction: !Equals [!Ref Environment, production]
Resources:
  TextFirst:
    Type: AWS::Lambda::Function
    Properties: !If
      - IsProduction
      - LoggingConfig:
          LogFormat: Text
          ApplicationLogLevel: INFO
      - LoggingConfig:
          LogFormat: JSON
          ApplicationLogLevel: INFO
  TextSecond:
    Type: AWS::Lambda::Function
    Properties: !If
      - IsProduction
      - LoggingConfig:
          LogFormat: JSON
          ApplicationLogLevel: INFO
      - LoggingConfig:
          LogFormat: Text
          ApplicationLogLevel: INFO
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3696"]);
    let cel_findings = selected_findings(&cel, template, &["E3696"]);

    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "conditional properties must not depend on branch order: {rego_findings:?}");
}

#[test]
fn lambda_log_level_validation_depends_only_on_explicit_text_format() {
    let template = r#"
AWSTemplateFormatVersion: "2010-09-09"
Transform: AWS::Serverless-2016-10-31
Parameters:
  FlexibleFormat:
    Type: String
    AllowedValues: [Text, JSON]
  UnknownFormat:
    Type: String
  Environment:
    Type: String
    AllowedValues: [managed, standard]
Conditions:
  UseManagedInstances: !Equals [!Ref Environment, managed]
Resources:
  ParameterFormat:
    Type: AWS::Lambda::Function
    Properties:
      Runtime: python3.12
      Handler: index.handler
      Role: arn:aws:iam::123456789012:role/lambda
      Code: {S3Bucket: example-bucket, S3Key: function.zip}
      LoggingConfig:
        LogFormat: !Ref FlexibleFormat
        ApplicationLogLevel: INFO
  UnknownParameterFormat:
    Type: AWS::Lambda::Function
    Properties:
      Runtime: python3.12
      Handler: index.handler
      Role: arn:aws:iam::123456789012:role/lambda
      Code: {S3Bucket: example-bucket, S3Key: function.zip}
      LoggingConfig:
        LogFormat: !Ref UnknownFormat
        SystemLogLevel: WARN
  OmittedFormat:
    Type: AWS::Lambda::Function
    Properties:
      Runtime: python3.12
      Handler: index.handler
      Role: arn:aws:iam::123456789012:role/lambda
      Code: {S3Bucket: example-bucket, S3Key: function.zip}
      LoggingConfig:
        ApplicationLogLevel: INFO
        SystemLogLevel: WARN
  ServerlessOmittedFormat:
    Type: AWS::Serverless::Function
    Properties:
      Runtime: python3.12
      Handler: index.handler
      CodeUri: s3://example-bucket/function.zip
      LoggingConfig:
        SystemLogLevel: WARN
  ManagedInstances:
    Type: AWS::Lambda::Function
    Properties:
      Runtime: python3.12
      Handler: index.handler
      Role: arn:aws:iam::123456789012:role/lambda
      Code: {S3Bucket: example-bucket, S3Key: function.zip}
      CapacityProviderConfig:
        LambdaManagedInstancesCapacityProviderConfig:
          CapacityProviderArn: arn:aws:lambda:us-east-1:123456789012:capacity-provider:example
      LoggingConfig:
        LogFormat: Text
        ApplicationLogLevel: INFO
        SystemLogLevel: WARN
  ServerlessManagedInstances:
    Type: AWS::Serverless::Function
    Properties:
      Runtime: python3.12
      Handler: index.handler
      CodeUri: s3://example-bucket/function.zip
      CapacityProviderConfig:
        Arn: arn:aws:lambda:us-east-1:123456789012:capacity-provider:example
      LoggingConfig:
        LogFormat: Text
        ApplicationLogLevel: INFO
        SystemLogLevel: WARN
  ConditionalCapacityProvider:
    Type: AWS::Lambda::Function
    Properties:
      Runtime: python3.12
      Handler: index.handler
      Role: arn:aws:iam::123456789012:role/lambda
      Code: {S3Bucket: example-bucket, S3Key: function.zip}
      CapacityProviderConfig: !If
        - UseManagedInstances
        - LambdaManagedInstancesCapacityProviderConfig:
            CapacityProviderArn: arn:aws:lambda:us-east-1:123456789012:capacity-provider:example
        - !Ref AWS::NoValue
      LoggingConfig:
        LogFormat: Text
        ApplicationLogLevel: INFO
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E3696"]);
    let cel_findings = selected_findings(&cel, template, &["E3696"]);

    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 3, "each expected text-format conflict must be reported once");
    for resource_id in ["ManagedInstances", "ServerlessManagedInstances", "ConditionalCapacityProvider"] {
        assert_eq!(
            rego_findings.iter().filter(|finding| finding.contains(&format!("|{resource_id}|"))).count(),
            1,
            "unexpected findings for {resource_id}: {rego_findings:?}"
        );
    }
    assert!(
        rego_findings.iter().all(|finding| finding.contains("|Properties.LoggingConfig.ApplicationLogLevel|")),
        "ApplicationLogLevel must be selected when both log levels are present: {rego_findings:?}"
    );
    assert!(
        rego_findings.iter().all(|finding| !finding.contains("UseManagedInstances")),
        "capacity-provider conditions do not affect text log-format validation: {rego_findings:?}"
    );
}

/// Asserts that both engines report identical findings, source spans and
/// condition scenarios included, and returns each finding's identity.
fn findings_identical_across_engines(template: &str, rule_ids: &[&str]) -> Vec<String> {
    let (rego, cel) = engines();
    assert_eq!(
        selected_findings_with_spans(&rego, template, rule_ids),
        selected_findings_with_spans(&cel, template, rule_ids),
        "{rule_ids:?} diagnostics must be identical across engines"
    );
    assert_eq!(
        selected_finding_scenarios(&rego, template, rule_ids),
        selected_finding_scenarios(&cel, template, rule_ids),
        "{rule_ids:?} condition scenarios must be identical across engines"
    );
    selected_findings(&rego, template, rule_ids)
}

fn finding_anchors(template: &str, rule_ids: &[&str]) -> Vec<String> {
    let (rego, _) = engines();
    selected_finding_anchors(&rego, template, rule_ids)
}

fn finding_scenarios(template: &str, rule_ids: &[&str]) -> Vec<String> {
    let (rego, _) = engines();
    selected_finding_scenarios(&rego, template, rule_ids)
}

#[test]
fn guardduty_detectors_setting_data_sources_and_features_are_reported_per_reachable_deployment() {
    let template = include_str!("../../resources/templates/bad/E3063_guardduty_detector_datasources_and_features.yaml");
    let findings = findings_identical_across_engines(template, &["E3063"]);

    let expected: Vec<String> = ["BothConfigured", "ConditionalDataSources", "ConditionalProperties"]
        .iter()
        .map(|detector| {
            format!(
                "E3063|Error|{detector}|Properties|'DataSources' and 'Features' cannot both be specified|\
                 Remove 'DataSources' and configure the detector with 'Features'"
            )
        })
        .collect();
    assert_eq!(findings, expected);
    assert_eq!(
        finding_anchors(template, &["E3063"]),
        [
            "BothConfigured|Properties|14:5",
            "ConditionalDataSources|Properties|24:5",
            "ConditionalProperties|Properties|38:9",
        ],
        "a conflict inside a conditional Properties block is anchored at the branch that sets both"
    );
}

#[test]
fn guardduty_detectors_with_one_configuration_per_deployment_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E3063_guardduty_detector_single_configuration.yaml");
    let findings = findings_identical_across_engines(template, &["E3063"]);
    assert!(findings.is_empty(), "no reachable deployment sets both properties: {findings:?}");
}

#[test]
fn acm_validation_domains_that_are_not_parent_domains_are_reported() {
    let template = include_str!("../../resources/templates/bad/E3503_acm_validation_domain_not_superdomain.yaml");
    let findings = findings_identical_across_engines(template, &["E3503"]);

    let fix = "Set ValidationDomain to the DomainName or one of its parent domains";
    assert_eq!(
        findings,
        [
            format!(
                "E3503|Error|Certificate|Properties.DomainValidationOptions.0.DomainName|ValidationDomain \
                 'example.org' must be DomainName 'www.example.com' or a superdomain of it|{fix}"
            ),
            format!(
                "E3503|Error|Certificate|Properties.DomainValidationOptions.2.DomainName|ValidationDomain \
                 'bar.com' must be DomainName 'foobar.com' or a superdomain of it|{fix}"
            ),
            format!(
                "E3503|Error|Certificate|Properties.DomainValidationOptions.3.DomainName|ValidationDomain \
                 'example.org' must be DomainName 'shop.example.net' or a superdomain of it|{fix}"
            ),
        ]
    );
    assert_eq!(
        finding_anchors(template, &["E3503"]),
        [
            "Certificate|Properties.DomainValidationOptions.0.DomainName|24:11",
            "Certificate|Properties.DomainValidationOptions.2.DomainName|28:11",
            "Certificate|Properties.DomainValidationOptions.3.DomainName|30:11",
        ]
    );
    assert_eq!(
        finding_scenarios(template, &["E3503"]),
        [
            "Certificate|Properties.DomainValidationOptions.0.DomainName|-",
            "Certificate|Properties.DomainValidationOptions.2.DomainName|-",
            "Certificate|Properties.DomainValidationOptions.3.DomainName|IsProduction=true",
        ],
        "a ValidationDomain selected by a condition is reported for the deployment that selects it"
    );
}

#[test]
fn acm_validation_domains_that_are_parent_domains_or_unknown_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E3503_acm_validation_domain_superdomains.yaml");
    let findings = findings_identical_across_engines(template, &["E3503"]);
    assert!(
        findings.is_empty(),
        "every reachable literal ValidationDomain contains its DomainName, an unreachable branch and a parameter \
         branch are not judged: {findings:?}"
    );
}

#[test]
fn lambda_environment_variables_are_measured_as_compact_utf8_json() {
    let template = include_str!("../../resources/templates/bad/E3697_lambda_environment_exceeds_4kb.yaml");
    let findings = findings_identical_across_engines(template, &["E3697"]);

    let expected: Vec<String> = [
        ("ConditionalVariables", 4223),
        ("MultibyteCharactersCount", 4156),
        ("ServerlessFunction", 4105),
        ("StructuralCharactersCount", 4105),
        ("UnknownValuesNotCounted", 4105),
        ("WideCharactersCount", 4123),
    ]
    .iter()
    .map(|(function, size)| {
        format!(
            "E3697|Error|{function}|Properties.Environment.Variables|Environment variables total {size} bytes, \
             which exceeds the 4 KB (4096 bytes) limit|Reduce the environment variables, for example by storing \
             large values in Parameter Store"
        )
    })
    .collect();
    assert_eq!(findings, expected);
    assert_eq!(
        finding_anchors(template, &["E3697"]),
        [
            "ConditionalVariables|Properties.Environment.Variables|120:13",
            "MultibyteCharactersCount|Properties.Environment.Variables|55:9",
            "ServerlessFunction|Properties.Environment.Variables|100:9",
            "StructuralCharactersCount|Properties.Environment.Variables|37:9",
            "UnknownValuesNotCounted|Properties.Environment.Variables|80:9",
            "WideCharactersCount|Properties.Environment.Variables|69:9",
        ],
        "a conditional variable map is anchored at the branch that exceeds the limit"
    );
    assert_eq!(
        finding_scenarios(template, &["E3697"]),
        [
            "ConditionalVariables|Properties.Environment.Variables|IsProduction=true",
            "MultibyteCharactersCount|Properties.Environment.Variables|-",
            "ServerlessFunction|Properties.Environment.Variables|-",
            "StructuralCharactersCount|Properties.Environment.Variables|-",
            "UnknownValuesNotCounted|Properties.Environment.Variables|-",
            "WideCharactersCount|Properties.Environment.Variables|-",
        ]
    );
}

#[test]
fn lambda_environment_variables_at_the_limit_or_unknown_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E3697_lambda_environment_within_4kb.yaml");
    let findings = findings_identical_across_engines(template, &["E3697"]);
    assert!(
        findings.is_empty(),
        "no reachable literal variable set is larger than 4096 bytes, an unreachable branch and a parameter \
         branch are not counted: {findings:?}"
    );
}

fn layer_arn_too_long(partition: &str, region: &str) -> String {
    format!("arn:{partition}:lambda:{region}:123456789012:layer:{}:1", "a".repeat(143))
}

fn layer_arn_length_finding(function: &str, layer_index: usize, arn: &str, max_length: usize, region: &str) -> String {
    format!(
        "E3716|Error|{function}|Properties.Layers.{layer_index}|'{arn}' is longer than {max_length} in '{region}'|\
         Use a layer version ARN of at most {max_length} characters"
    )
}

#[test]
fn lambda_layer_arns_are_limited_by_the_partition_and_region_they_name() {
    let template = include_str!("../../resources/templates/bad/E3716_lambda_layer_arn_too_long.yaml");
    let findings = findings_identical_across_engines(template, &["E3716"]);

    let commercial_arn = layer_arn_too_long("aws", "us-east-1");
    let gov_cloud_arn = layer_arn_too_long("aws-us-gov", "us-gov-west-1");
    assert_eq!(
        findings,
        [
            layer_arn_length_finding("ConditionalLayer", 0, &commercial_arn, 188, "us-east-1"),
            layer_arn_length_finding("SecondLayerTooLong", 1, &commercial_arn, 188, "us-east-1"),
            layer_arn_length_finding("ServerlessFunction", 0, &commercial_arn, 188, "us-east-1"),
            layer_arn_length_finding("TooLongInGovCloud", 0, &gov_cloud_arn, 199, "us-gov-west-1"),
            layer_arn_length_finding("TooLongInUsEast1", 0, &commercial_arn, 188, "us-east-1"),
        ]
    );
    assert_eq!(
        finding_anchors(template, &["E3716"]),
        [
            "ConditionalLayer|Properties.Layers.0|57:30",
            "SecondLayerTooLong|Properties.Layers.1|40:11",
            "ServerlessFunction|Properties.Layers.0|48:11",
            "TooLongInGovCloud|Properties.Layers.0|30:11",
            "TooLongInUsEast1|Properties.Layers.0|21:11",
        ],
        "a conditional layer ARN is anchored at the branch that is too long"
    );
    assert_eq!(
        finding_scenarios(template, &["E3716"]),
        [
            "ConditionalLayer|Properties.Layers.0|IsProduction=true",
            "SecondLayerTooLong|Properties.Layers.1|-",
            "ServerlessFunction|Properties.Layers.0|-",
            "TooLongInGovCloud|Properties.Layers.0|-",
            "TooLongInUsEast1|Properties.Layers.0|-",
        ]
    );
}

fn region_config(region: Option<&str>) -> ValidateConfig {
    ValidateConfig {
        pseudo_parameter_overrides: PseudoParameterOverrides {
            region: region.map(str::to_string),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// The E3716 findings for `template` with `region` configured, identical across
/// engines in rule, severity, location, message and condition scenario.
fn layer_arn_findings_in_region(template: &str, region: Option<&str>) -> Vec<String> {
    let (rego, cel) = engines();
    let findings_with_scenarios = |engine: &dyn ValidationEngine| {
        let mut findings: Vec<String> =
            selected_diagnostics_with_config(engine, template, &["E3716"], region_config(region))
                .iter()
                .map(|diagnostic| {
                    format!(
                        "{}|{:?}|{:?}",
                        diagnostic_identity(diagnostic),
                        diagnostic.location,
                        diagnostic.condition_scenario
                    )
                })
                .collect();
        findings.sort();
        findings
    };
    assert_eq!(
        findings_with_scenarios(&rego),
        findings_with_scenarios(&cel),
        "layer ARN diagnostics must be identical in {region:?}"
    );
    selected_findings_with_config(&rego, template, &["E3716"], region_config(region))
}

#[test]
fn lambda_layer_arn_length_is_judged_against_the_configured_region_for_every_layer() {
    let template = include_str!("../../resources/templates/bad/E3716_lambda_layer_arn_too_long.yaml");
    let commercial_arn = layer_arn_too_long("aws", "us-east-1");
    let gov_cloud_arn = layer_arn_too_long("aws-us-gov", "us-gov-west-1");
    let every_layer_in = |max_length: usize, region: &str| {
        vec![
            layer_arn_length_finding("ConditionalLayer", 0, &commercial_arn, max_length, region),
            layer_arn_length_finding("SecondLayerTooLong", 1, &commercial_arn, max_length, region),
            layer_arn_length_finding("ServerlessFunction", 0, &commercial_arn, max_length, region),
            layer_arn_length_finding("TooLongInGovCloud", 0, &gov_cloud_arn, max_length, region),
            layer_arn_length_finding("TooLongInUsEast1", 0, &commercial_arn, max_length, region),
        ]
    };
    for (region, expected_findings) in [
        ("us-gov-west-1", vec![layer_arn_length_finding("TooLongInGovCloud", 0, &gov_cloud_arn, 199, "us-gov-west-1")]),
        ("us-east-1", every_layer_in(188, "us-east-1")),
        ("eu-west-1", every_layer_in(188, "eu-west-1")),
    ] {
        assert_eq!(
            layer_arn_findings_in_region(template, Some(region)),
            expected_findings,
            "a configured Region measures every layer against its own limit, whatever Region the layer names"
        );
    }
}

#[test]
fn lambda_layer_arn_partition_boundaries_follow_the_configured_region_or_the_arn() {
    let template = include_str!("../../resources/templates/bad/E3716_layer_arn_partition_region_boundaries.yaml");
    let at_limit = |partition: &str, region: &str| {
        format!("arn:{partition}:lambda:{region}:123456789012:layer:{}:1", "a".repeat(142))
    };
    let commercial_past_limit = layer_arn_too_long("aws", "eu-west-1");
    let gov_cloud_at_limit = at_limit("aws-us-gov", "us-gov-west-1");
    let gov_cloud_past_limit = layer_arn_too_long("aws-us-gov", "us-gov-west-1");
    let china_at_limit = at_limit("aws-cn", "cn-north-1");
    let china_past_limit = layer_arn_too_long("aws-cn", "cn-north-1");
    let longer_region_at_limit = at_limit("aws", "ap-southeast-1");

    assert_eq!(
        layer_arn_findings_in_region(template, None),
        [
            layer_arn_length_finding("ChinaPastLimit", 0, &china_past_limit, 192, "cn-north-1"),
            layer_arn_length_finding("CommercialPastLimit", 0, &commercial_past_limit, 188, "eu-west-1"),
            layer_arn_length_finding("GovCloudPastLimit", 0, &gov_cloud_past_limit, 199, "us-gov-west-1"),
        ],
        "with no Region configured each ARN is judged at the limit of the partition and Region it names"
    );
    assert_eq!(
        layer_arn_findings_in_region(template, Some("eu-west-1")),
        [
            layer_arn_length_finding("ChinaAtLimit", 0, &china_at_limit, 188, "eu-west-1"),
            layer_arn_length_finding("ChinaPastLimit", 0, &china_past_limit, 188, "eu-west-1"),
            layer_arn_length_finding("CommercialPastLimit", 0, &commercial_past_limit, 188, "eu-west-1"),
            layer_arn_length_finding("GovCloudAtLimit", 0, &gov_cloud_at_limit, 188, "eu-west-1"),
            layer_arn_length_finding("GovCloudPastLimit", 0, &gov_cloud_past_limit, 188, "eu-west-1"),
            layer_arn_length_finding("LongerRegionAtLimit", 0, &longer_region_at_limit, 188, "eu-west-1"),
        ],
        "a commercial Region allows 188 characters to every layer"
    );
    assert_eq!(
        layer_arn_findings_in_region(template, Some("us-gov-west-1")),
        [layer_arn_length_finding("GovCloudPastLimit", 0, &gov_cloud_past_limit, 199, "us-gov-west-1")],
        "a GovCloud Region allows 199 characters to every layer"
    );
    assert_eq!(
        layer_arn_findings_in_region(template, Some("cn-north-1")),
        [
            layer_arn_length_finding("ChinaPastLimit", 0, &china_past_limit, 192, "cn-north-1"),
            layer_arn_length_finding("GovCloudAtLimit", 0, &gov_cloud_at_limit, 192, "cn-north-1"),
            layer_arn_length_finding("GovCloudPastLimit", 0, &gov_cloud_past_limit, 192, "cn-north-1"),
            layer_arn_length_finding("LongerRegionAtLimit", 0, &longer_region_at_limit, 192, "cn-north-1"),
        ],
        "a China Region allows 192 characters to every layer"
    );
}

#[test]
fn lambda_layer_arns_within_the_limit_of_the_region_they_name_are_not_reported_without_a_region() {
    let template = include_str!("../../resources/templates/good/E3716_layer_arn_within_its_own_region_limit.yaml");
    assert!(
        layer_arn_findings_in_region(template, None).is_empty(),
        "an ARN at the limit of its own GovCloud, China or longer commercial Region is accepted"
    );
    assert_eq!(
        layer_arn_findings_in_region(template, Some("us-east-1")).len(),
        3,
        "each of those ARNs is longer than the us-east-1 limit once that Region is configured"
    );
}

#[test]
fn configured_region_judges_a_layer_value_that_is_not_an_arn() {
    let template = format!(
        "Resources:
  Function:
    Type: AWS::Lambda::Function
    Properties:
      Layers:
        - layer-{}
",
        "a".repeat(190)
    );
    assert!(
        layer_arn_findings_in_region(&template, None).is_empty(),
        "a value without an ARN Region is not judged when no Region is configured"
    );
    assert_eq!(
        layer_arn_findings_in_region(&template, Some("us-east-1")),
        [layer_arn_length_finding("Function", 0, &format!("layer-{}", "a".repeat(190)), 188, "us-east-1")],
        "the configured Region sets the limit for every literal layer value"
    );
}

#[test]
fn lambda_layer_arns_at_their_limit_or_unknown_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E3716_lambda_layer_arn_within_limit.yaml");
    let findings = findings_identical_across_engines(template, &["E3716"]);
    assert!(
        findings.is_empty(),
        "no reachable literal layer ARN is longer than its limit, an unreachable branch and a parameter branch \
         are not judged: {findings:?}"
    );
}

#[test]
fn rds_instances_whose_storage_encryption_disagrees_with_their_cluster_are_reported() {
    let template =
        include_str!("../../resources/templates/bad/E3709_rds_instance_cluster_storage_encryption_mismatch.yaml");
    let findings = findings_identical_across_engines(template, &["E3709"]);

    let fix = "Remove StorageEncrypted from the DB instance or set it to match its DB cluster";
    let unencrypted_on_encrypted_cluster = |instance: &str| {
        format!(
            "E3709|Error|{instance}|Properties.StorageEncrypted|StorageEncrypted false does not match DBCluster \
             'EncryptedCluster', which is encrypted|{fix}"
        )
    };
    assert_eq!(
        findings,
        [
            unencrypted_on_encrypted_cluster("ConditionalClusterInstance"),
            unencrypted_on_encrypted_cluster("ConditionalInstance"),
            format!(
                "E3709|Error|EncryptedInstanceOnDefaultCluster|Properties.StorageEncrypted|StorageEncrypted true \
                 does not match DBCluster 'DefaultCluster', which is not encrypted|{fix}"
            ),
            format!(
                "E3709|Error|StringUnencryptedInstance|Properties.StorageEncrypted|StorageEncrypted false does not \
                 match DBCluster 'StringEncryptedCluster', which is encrypted|{fix}"
            ),
            unencrypted_on_encrypted_cluster("UnencryptedInstance"),
        ]
    );
    assert_eq!(
        finding_anchors(template, &["E3709"]),
        [
            "ConditionalClusterInstance|Properties.StorageEncrypted|68:7",
            "ConditionalInstance|Properties.StorageEncrypted|61:44",
            "EncryptedInstanceOnDefaultCluster|Properties.StorageEncrypted|47:7",
            "StringUnencryptedInstance|Properties.StorageEncrypted|54:7",
            "UnencryptedInstance|Properties.StorageEncrypted|40:7",
        ],
        "a conditional StorageEncrypted is anchored at the branch that disagrees with the cluster"
    );
    assert_eq!(
        finding_scenarios(template, &["E3709"]),
        [
            "ConditionalClusterInstance|Properties.StorageEncrypted|IsProduction=true",
            "ConditionalInstance|Properties.StorageEncrypted|IsProduction=true",
            "EncryptedInstanceOnDefaultCluster|Properties.StorageEncrypted|-",
            "StringUnencryptedInstance|Properties.StorageEncrypted|-",
            "UnencryptedInstance|Properties.StorageEncrypted|-",
        ],
        "a condition selecting the value or the cluster is reported for the deployment it selects"
    );
}

#[test]
fn rds_instances_matching_or_inheriting_cluster_encryption_are_not_reported() {
    let template =
        include_str!("../../resources/templates/good/E3709_rds_instance_cluster_storage_encryption_consistent.yaml");
    let findings = findings_identical_across_engines(template, &["E3709"]);
    assert!(
        findings.is_empty(),
        "no instance provably disagrees with its cluster in a reachable deployment, and an unreachable branch or a \
         parameter branch is not judged: {findings:?}"
    );
}

#[test]
fn rds_clusters_whose_storage_encryption_a_condition_removes_are_unencrypted_in_that_deployment() {
    let template =
        include_str!("../../resources/templates/bad/E3709_rds_cluster_conditional_novalue_storage_encrypted.yaml");
    let findings = findings_identical_across_engines(template, &["E3709"]);

    let fix = "Remove StorageEncrypted from the DB instance or set it to match its DB cluster";
    let encrypted_on_unencrypted_cluster = |instance: &str, cluster: &str| {
        format!(
            "E3709|Error|{instance}|Properties.StorageEncrypted|StorageEncrypted true does not match DBCluster \
             '{cluster}', which is not encrypted|{fix}"
        )
    };
    assert_eq!(
        findings,
        [
            encrypted_on_unencrypted_cluster(
                "EncryptedInstanceOnConditionalPropertiesCluster",
                "ConditionalPropertiesCluster"
            ),
            encrypted_on_unencrypted_cluster("EncryptedInstanceOnElseNoValueCluster", "ElseNoValueCluster"),
            encrypted_on_unencrypted_cluster("EncryptedInstanceOnFalseOrNoValueCluster", "FalseOrNoValueCluster"),
            encrypted_on_unencrypted_cluster("EncryptedInstanceOnNestedNoValueCluster", "NestedNoValueCluster"),
            encrypted_on_unencrypted_cluster("EncryptedInstanceOnThenNoValueCluster", "ThenNoValueCluster"),
        ],
        "an Fn::If branch yielding AWS::NoValue on either side, nested, beside a literal false, or through a conditional \
         Properties block leaves the cluster unencrypted in that deployment"
    );
    assert_eq!(
        finding_scenarios(template, &["E3709"]),
        [
            "EncryptedInstanceOnConditionalPropertiesCluster|Properties.StorageEncrypted|Encrypted=false",
            "EncryptedInstanceOnElseNoValueCluster|Properties.StorageEncrypted|Encrypted=false",
            "EncryptedInstanceOnFalseOrNoValueCluster|Properties.StorageEncrypted|Encrypted=false",
            "EncryptedInstanceOnNestedNoValueCluster|Properties.StorageEncrypted|Encrypted=false,IsProduction=true",
            "EncryptedInstanceOnThenNoValueCluster|Properties.StorageEncrypted|Encrypted=true",
        ],
        "the deployment that removes StorageEncrypted is the reported witness"
    );
}

#[test]
fn rds_instances_agreeing_with_a_conditionally_removed_cluster_encryption_are_not_reported() {
    let template = include_str!(
        "../../resources/templates/good/E3709_rds_cluster_conditional_novalue_storage_encrypted_consistent.yaml"
    );
    let findings = findings_identical_across_engines(template, &["E3709"]);
    assert!(
        findings.is_empty(),
        "an omitted, following, or condition-scoped instance value, a snapshot present where the property is removed, \
         and a parameter value are not reported: {findings:?}"
    );
}

#[test]
fn geneve_target_groups_behind_listener_rules_are_reported_once_per_target_group() {
    let template = include_str!("../../resources/templates/bad/E3711_listener_rule_geneve_target_group.yaml");
    let findings = findings_identical_across_engines(template, &["E3711"]);

    let expected: Vec<String> = [
        "ConditionalGeneveTargetGroup",
        "ConditionalProtocolTargetGroup",
        "GeneveTargetGroup",
        "WeightedGeneveTargetGroup",
    ]
    .iter()
    .map(|target_group| {
        format!(
            "E3711|Error|{target_group}|Properties.Protocol|Listener rules cannot forward to this target group \
             because only Gateway Load Balancers support the GENEVE protocol|Forward the listener rule to a \
             target group whose protocol its load balancer supports"
        )
    })
    .collect();
    assert_eq!(findings, expected, "a target group named by several rules or a ForwardConfig is reported once");
    assert_eq!(
        finding_anchors(template, &["E3711"]),
        [
            "ConditionalGeneveTargetGroup|Properties.Protocol|39:7",
            "ConditionalProtocolTargetGroup|Properties.Protocol|45:36",
            "GeneveTargetGroup|Properties.Protocol|21:7",
            "WeightedGeneveTargetGroup|Properties.Protocol|27:7",
        ],
        "a conditional protocol is anchored at the GENEVE branch"
    );
    assert_eq!(
        finding_scenarios(template, &["E3711"]),
        [
            "ConditionalGeneveTargetGroup|Properties.Protocol|IsProduction=true",
            "ConditionalProtocolTargetGroup|Properties.Protocol|IsProduction=true",
            "GeneveTargetGroup|Properties.Protocol|-",
            "WeightedGeneveTargetGroup|Properties.Protocol|-",
        ],
        "a condition selecting the target group or its protocol is reported for the deployment it selects"
    );
}

#[test]
fn listener_rules_forwarding_to_supported_or_unknown_target_groups_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E3711_listener_rule_target_group_protocols.yaml");
    let findings = findings_identical_across_engines(template, &["E3711"]);
    assert!(
        findings.is_empty(),
        "no listener rule provably forwards to a GENEVE target group in a reachable deployment: {findings:?}"
    );
}

#[test]
fn target_tracking_policies_on_fixed_size_groups_are_reported() {
    let template = include_str!("../../resources/templates/bad/E3712_target_tracking_fixed_size_group.yaml");
    let findings = findings_identical_across_engines(template, &["E3712"]);

    let expected: Vec<String> = [("ConditionalSizedGroup", 1), ("FixedSizeGroup", 1), ("IntegerFixedSizeGroup", 2)]
        .iter()
        .map(|(group, size)| {
            format!(
                "E3712|Error|{group}|Properties.MaxSize|MaxSize {size} must be greater than MinSize {size} for a \
                 TargetTrackingScaling policy to scale the group|Set MaxSize greater than MinSize so the target \
                 tracking policy can scale the group"
            )
        })
        .collect();
    assert_eq!(findings, expected);
    assert_eq!(
        finding_anchors(template, &["E3712"]),
        [
            "ConditionalSizedGroup|Properties.MaxSize|62:35",
            "FixedSizeGroup|Properties.MaxSize|24:7",
            "IntegerFixedSizeGroup|Properties.MaxSize|34:7",
        ],
        "a conditional MaxSize is anchored at the branch that cannot scale"
    );
    assert_eq!(
        finding_scenarios(template, &["E3712"]),
        [
            "ConditionalSizedGroup|Properties.MaxSize|IsProduction=true",
            "FixedSizeGroup|Properties.MaxSize|-",
            "IntegerFixedSizeGroup|Properties.MaxSize|-",
        ]
    );
}

#[test]
fn target_tracking_policies_on_scalable_or_unknown_groups_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E3712_target_tracking_scalable_group.yaml");
    let findings = findings_identical_across_engines(template, &["E3712"]);
    assert!(
        findings.is_empty(),
        "no target tracking policy provably targets a fixed-size group in a reachable deployment: {findings:?}"
    );
}

#[test]
fn fargate_services_report_unsupported_task_definition_log_drivers() {
    let template = include_str!("../../resources/templates/bad/E3713_fargate_service_unsupported_log_driver.yaml");
    let findings = findings_identical_across_engines(template, &["E3713"]);

    let fix = "Use 'awslogs', 'splunk', or 'awsfirelens'";
    let unsupported_driver = |task_definition: &str, container_index: usize, log_driver: &str| {
        format!(
            "E3713|Error|{task_definition}|Properties.ContainerDefinitions.{container_index}.LogConfiguration.\
             LogDriver|Log driver '{log_driver}' is not supported for tasks that run on Fargate|{fix}"
        )
    };
    assert_eq!(
        findings,
        [
            unsupported_driver("ConditionalDriverTaskDefinition", 0, "json-file"),
            unsupported_driver("JournaldTaskDefinition", 0, "journald"),
            unsupported_driver("SyslogTaskDefinition", 0, "syslog"),
            unsupported_driver("TaskDefinition", 1, "json-file"),
        ]
    );
    assert_eq!(
        finding_anchors(template, &["E3713"]),
        [
            "ConditionalDriverTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|76:43",
            "JournaldTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|101:13",
            "SyslogTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|45:13",
            "TaskDefinition|Properties.ContainerDefinitions.1.LogConfiguration.LogDriver|34:13",
        ],
        "a conditional log driver is anchored at the unsupported branch"
    );
    assert_eq!(
        finding_scenarios(template, &["E3713"]),
        [
            "ConditionalDriverTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|\
             IsProduction=true",
            "JournaldTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|IsProduction=true",
            "SyslogTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|-",
            "TaskDefinition|Properties.ContainerDefinitions.1.LogConfiguration.LogDriver|-",
        ],
        "a condition selecting the log driver or the Fargate launch type is reported for the deployment it selects"
    );
}

#[test]
fn fargate_services_with_supported_or_unknown_log_drivers_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E3713_fargate_service_supported_log_drivers.yaml");
    let findings = findings_identical_across_engines(template, &["E3713"]);
    assert!(
        findings.is_empty(),
        "no Fargate service provably runs an unsupported log driver in a reachable deployment: {findings:?}"
    );
}

#[test]
fn fargate_capacity_provider_entries_that_place_tasks_report_unsupported_log_drivers() {
    let template = include_str!("../../resources/templates/bad/E3713_fargate_capacity_provider_placement.yaml");
    let findings = findings_identical_across_engines(template, &["E3713"]);

    let fix = "Use 'awslogs', 'splunk', or 'awsfirelens'";
    let unsupported_driver = |task_definition: &str, log_driver: &str| {
        format!(
            "E3713|Error|{task_definition}|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|Log driver \
             '{log_driver}' is not supported for tasks that run on Fargate|{fix}"
        )
    };
    assert_eq!(
        findings,
        [
            unsupported_driver("BaseTaskDefinition", "json-file"),
            unsupported_driver("BaseWithParameterWeightTaskDefinition", "json-file"),
            unsupported_driver("ConditionalEntryTaskDefinition", "logentries"),
            unsupported_driver("ConditionalWeightTaskDefinition", "gelf"),
            unsupported_driver("OnePlacingEntryTaskDefinition", "syslog"),
            unsupported_driver("SharedTaskDefinition", "json-file"),
            unsupported_driver("StringWeightTaskDefinition", "journald"),
            unsupported_driver("WeightTaskDefinition", "syslog"),
        ],
        "a base, also beside an unknown weight, a weight, a string weight, a conditional weight or entry, and one \
         placing entry of two each run the task on Fargate; an entry without a positive count places no task, even \
         alone; a task shared by a launch-type and a strategy service is reported once"
    );
    assert_eq!(
        finding_scenarios(template, &["E3713"]),
        [
            "BaseTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|-",
            "BaseWithParameterWeightTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|-",
            "ConditionalEntryTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|\
             IsProduction=true",
            "ConditionalWeightTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|\
             IsProduction=true",
            "OnePlacingEntryTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|-",
            "SharedTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|-",
            "StringWeightTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|-",
            "WeightTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|-",
        ],
        "a condition selecting the placing entry is reported for the deployment it selects"
    );
}

fn suppressed_count(engine: &dyn ValidationEngine, template: &str) -> u32 {
    let validator = SchemaValidator::default();
    validate_bytes(engine, &validator, template.as_bytes(), ValidateConfig::default()).unwrap().metadata.suppressed
}

#[test]
fn fargate_services_sharing_a_task_definition_leave_the_suppressed_count_equal_across_engines() {
    let template = include_str!("../../resources/templates/bad/E3713_fargate_capacity_provider_placement.yaml");
    let (rego, cel) = engines();
    assert_eq!(
        suppressed_count(&cel, template),
        suppressed_count(&rego, template),
        "a finding two services lead to is handed over once, so no engine counts a dropped copy"
    );
}

#[test]
fn findings_placed_on_a_resource_several_others_reference_leave_the_suppressed_count_equal_across_engines() {
    let template = r#"
Resources:
  TaskDefinition:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions:
        - {Name: app, Image: nginx, LogConfiguration: {LogDriver: awslogs}}
  ServiceOne:
    Type: AWS::ECS::Service
    Properties: {TaskDefinition: !Ref TaskDefinition, LaunchType: FARGATE}
  ServiceTwo:
    Type: AWS::ECS::Service
    Properties: {TaskDefinition: !Ref TaskDefinition, LaunchType: FARGATE}
  FixedGroup:
    Type: AWS::AutoScaling::AutoScalingGroup
    Properties: {MinSize: "2", MaxSize: "2", AvailabilityZones: [us-east-1a], LaunchConfigurationName: hosts}
  PolicyOne:
    Type: AWS::AutoScaling::ScalingPolicy
    Properties: {AutoScalingGroupName: !Ref FixedGroup, PolicyType: TargetTrackingScaling}
  PolicyTwo:
    Type: AWS::AutoScaling::ScalingPolicy
    Properties: {AutoScalingGroupName: !Ref FixedGroup, PolicyType: TargetTrackingScaling}
  ApiOne: {Type: AWS::ApiGateway::RestApi, Properties: {Name: one}}
  ApiTwo: {Type: AWS::ApiGateway::RestApi, Properties: {Name: two}}
  Authorizer:
    Type: AWS::ApiGateway::Authorizer
    Properties: {Name: cognito, RestApiId: !Ref ApiTwo, Type: COGNITO_USER_POOLS}
  MethodOne:
    Type: AWS::ApiGateway::Method
    Properties: {RestApiId: !Ref ApiOne, HttpMethod: GET, AuthorizationType: CUSTOM, AuthorizerId: !Ref Authorizer}
  MethodTwo:
    Type: AWS::ApiGateway::Method
    Properties: {RestApiId: !Ref ApiOne, HttpMethod: POST, AuthorizationType: CUSTOM, AuthorizerId: !Ref Authorizer}
  Deployment: {Type: AWS::ApiGateway::Deployment, Properties: {RestApiId: !Ref ApiTwo}}
  StageOne:
    Type: AWS::ApiGateway::Stage
    Properties: {RestApiId: !Ref ApiOne, DeploymentId: !Ref Deployment, StageName: one}
  StageTwo:
    Type: AWS::ApiGateway::Stage
    Properties: {RestApiId: !Ref ApiOne, DeploymentId: !Ref Deployment, StageName: two}
"#;
    let shared_target_rules = ["E3054", "E3698", "E3699", "E3708", "E3712"];
    let findings = findings_identical_across_engines(template, &shared_target_rules);
    assert_eq!(
        findings.len(),
        shared_target_rules.len(),
        "each rule reports its shared target once however many resources reference it: {findings:?}"
    );
    let (rego, cel) = engines();
    assert_eq!(
        suppressed_count(&cel, template),
        suppressed_count(&rego, template),
        "no engine hands over a second copy of a finding for the next resource that references the target"
    );
    let model = Arc::new(SemanticModel::from_bytes(template.as_bytes()).unwrap());
    let handed_over = |engine: &dyn ValidationEngine| {
        let diagnostics = engine.evaluate_rules(&model, &ValidateConfig::default()).unwrap();
        diagnostics.iter().filter(|diagnostic| shared_target_rules.contains(&diagnostic.rule_id.as_str())).count()
    };
    assert_eq!(
        (handed_over(&rego), handed_over(&cel)),
        (shared_target_rules.len(), shared_target_rules.len()),
        "each engine hands over one finding per rule before any repeat is dropped"
    );
}

#[test]
fn a_resource_named_as_deployment_and_as_authorizer_keeps_the_finding_of_each_rule() {
    let template = r#"
Resources:
  AuthorizerApi: {Type: AWS::ApiGateway::RestApi, Properties: {Name: authorizer}}
  ConsumerApi: {Type: AWS::ApiGateway::RestApi, Properties: {Name: consumer}}
  Shared:
    Type: AWS::ApiGateway::Authorizer
    Properties: {Name: shared, RestApiId: !Ref AuthorizerApi, Type: TOKEN}
  Stage:
    Type: AWS::ApiGateway::Stage
    Properties: {RestApiId: !Ref ConsumerApi, DeploymentId: !Ref Shared, StageName: live}
  Method:
    Type: AWS::ApiGateway::Method
    Properties: {RestApiId: !Ref ConsumerApi, HttpMethod: GET, AuthorizationType: CUSTOM, AuthorizerId: !Ref Shared}
"#;
    let findings = findings_identical_across_engines(template, &["E3698", "E3699"]);
    assert_eq!(
        findings,
        [
            "E3698|Error|Shared|Properties.RestApiId|{'Ref': 'ConsumerApi'} was expected|",
            "E3699|Error|Shared|Properties.RestApiId|{'Ref': 'ConsumerApi'} was expected|",
        ],
        "the stage rule and the method rule each report the resource both of them reach"
    );
}

#[test]
fn fargate_entries_left_alone_without_a_positive_count_are_not_reported() {
    let template = r#"
Parameters:
  Environment: {Type: String, AllowedValues: [development, production]}
  Tier: {Type: String, AllowedValues: [gold, silver]}
  Colour: {Type: String, AllowedValues: [blue, green]}
Conditions:
  IsProduction: !Equals [!Ref Environment, production]
  IsGold: !Equals [!Ref Tier, gold]
  IsBlue: !Equals [!Ref Colour, blue]
Resources:
  AsgProvider: {Type: AWS::ECS::CapacityProvider}
  TwoSiblingsTaskDefinition:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions:
        - {Name: app, Image: nginx, LogConfiguration: {LogDriver: json-file}}
  ThreeSiblingsTaskDefinition:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions:
        - {Name: app, Image: nginx, LogConfiguration: {LogDriver: syslog}}
  TwoSiblingsService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TwoSiblingsTaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE}
        - !If [IsProduction, {CapacityProvider: !Ref AsgProvider, Weight: 1}, !Ref AWS::NoValue]
        - !If [IsGold, {CapacityProvider: !Ref AsgProvider, Weight: 2}, !Ref AWS::NoValue]
  ThreeSiblingsService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref ThreeSiblingsTaskDefinition
      CapacityProviderStrategy:
        - !If [IsProduction, {CapacityProvider: !Ref AsgProvider, Weight: 1}, !Ref AWS::NoValue]
        - !If [IsGold, {CapacityProvider: !Ref AsgProvider, Weight: 2}, !Ref AWS::NoValue]
        - {CapacityProvider: FARGATE_SPOT, Weight: 0, Base: 0}
        - !If [IsBlue, {CapacityProvider: !Ref AsgProvider, Weight: 3}, !Ref AWS::NoValue]
"#;
    let findings = findings_identical_across_engines(template, &["E3713"]);
    assert!(
        findings.is_empty(),
        "an entry left alone where every conditional sibling is removed places no task without a positive weight \
         or base: {findings:?}"
    );
}

#[test]
fn lone_fargate_capacity_provider_entries_without_a_positive_count_are_not_reported() {
    let template =
        include_str!("../../resources/templates/good/E3713_lone_capacity_provider_entry_without_positive_count.yaml");
    let (rego, cel) = engines();
    let validator = SchemaValidator::default();
    for engine in [&rego as &dyn ValidationEngine, &cel] {
        let report = validate_bytes(engine, &validator, template.as_bytes(), ValidateConfig::default()).unwrap();
        let mut findings: Vec<String> = report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.severity >= Severity::Warn)
            .map(|diagnostic| format!("{}|{}", diagnostic.rule_id, diagnostic.property_path.as_deref().unwrap_or("")))
            .collect();
        findings.sort();
        assert_eq!(
            findings,
            ["W9003|Properties.CapacityProviderStrategy.0.Base", "W9003|Properties.CapacityProviderStrategy.0.Weight"],
            "a lone Fargate entry with zero, omitted, or unknown weight and base places no task, so only the string \
             counts are reported, as coerced"
        );
    }
}

#[test]
fn lone_fargate_capacity_provider_entries_with_a_positive_count_are_reported() {
    let template = include_str!("../../resources/templates/bad/E3713_lone_capacity_provider_entry_positive_count.yaml");
    let findings = findings_identical_across_engines(template, &["E3713"]);

    let fix = "Use 'awslogs', 'splunk', or 'awsfirelens'";
    let unsupported_driver = |task_definition: &str, log_driver: &str| {
        format!(
            "E3713|Error|{task_definition}|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|Log driver \
             '{log_driver}' is not supported for tasks that run on Fargate|{fix}"
        )
    };
    assert_eq!(
        findings,
        [
            unsupported_driver("ConditionalWeightTaskDefinition", "syslog"),
            unsupported_driver("WeightTaskDefinition", "json-file"),
        ],
        "a lone entry with a positive weight runs the task on Fargate"
    );
    assert_eq!(
        finding_scenarios(template, &["E3713"]),
        [
            "ConditionalWeightTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|\
             IsProduction=true",
            "WeightTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|-",
        ],
        "a weight removed with AWS::NoValue places no task, so only the deployment keeping it is reported"
    );
}

#[test]
fn fargate_capacity_provider_entries_that_place_no_task_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E3713_capacity_provider_zero_weight_entries.yaml");
    let findings = findings_identical_across_engines(template, &["E3713"]);
    assert!(
        findings.is_empty(),
        "a Fargate entry beside another provider with zero, omitted, removed, or unknown weight and base places no \
         task: {findings:?}"
    );
}

fn unsupported_fargate_log_driver_finding(task_definition: &str, log_driver: &str) -> String {
    format!(
        "E3713|Error|{task_definition}|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|Log driver \
         '{log_driver}' is not supported for tasks that run on Fargate|Use 'awslogs', 'splunk', or 'awsfirelens'"
    )
}

#[test]
fn fargate_entries_in_a_strategy_with_a_positive_weight_report_unsupported_log_drivers() {
    let template =
        include_str!("../../resources/templates/bad/E3713_strategy_with_positive_weight_places_fargate_tasks.yaml");
    let findings = findings_identical_across_engines(template, &["E3713"]);
    assert_eq!(
        findings,
        [
            unsupported_fargate_log_driver_finding("BaseBesideConditionalWeightTaskDefinition", "syslog"),
            unsupported_fargate_log_driver_finding("BaseBesideStringWeightTaskDefinition", "journald"),
            unsupported_fargate_log_driver_finding("WeightBesideZeroWeightTaskDefinition", "json-file"),
        ],
        "a positive Fargate weight beside a zero weight, and a Fargate base beside a positive weight, place tasks"
    );
    assert_eq!(
        finding_scenarios(template, &["E3713"]),
        [
            "BaseBesideConditionalWeightTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|\
             IsProduction=true",
            "BaseBesideStringWeightTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|-",
            "WeightBesideZeroWeightTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|-",
        ],
        "a Fargate base places tasks only in the deployment that keeps the sibling's positive weight"
    );
}

#[test]
fn fargate_entries_in_a_strategy_without_a_positive_weight_are_not_reported() {
    let template =
        include_str!("../../resources/templates/good/E3713_strategy_without_positive_weight_places_no_task.yaml");
    let findings = findings_identical_across_engines(template, &["E3713"]);
    assert!(
        findings.is_empty(),
        "ECS rejects a strategy without a positive weight, so a Fargate base places no task when every weight is \
         zero, a string zero, omitted, removed, or a parameter, also when the Fargate entry is alone: {findings:?}"
    );
}

#[test]
fn services_placed_by_a_fargate_cluster_default_strategy_report_unsupported_log_drivers() {
    let template =
        include_str!("../../resources/templates/bad/E3713_cluster_default_strategy_places_fargate_tasks.yaml");
    let findings = findings_identical_across_engines(template, &["E3713"]);
    assert_eq!(
        findings,
        [
            unsupported_fargate_log_driver_finding("AssociationDefaultTaskDefinition", "fluentd"),
            unsupported_fargate_log_driver_finding("ConditionalClusterTaskDefinition", "gelf"),
            unsupported_fargate_log_driver_finding("ConditionalDefaultTaskDefinition", "journald"),
            unsupported_fargate_log_driver_finding("EmptyStrategyTaskDefinition", "syslog"),
            unsupported_fargate_log_driver_finding("OmittedPlacementTaskDefinition", "json-file"),
        ],
        "an omitted or empty service placement uses the Fargate default of the cluster or its one association"
    );
    assert_eq!(
        finding_scenarios(template, &["E3713"]),
        [
            "AssociationDefaultTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|-",
            "ConditionalClusterTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|\
             IsProduction=true",
            "ConditionalDefaultTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|\
             IsProduction=true",
            "EmptyStrategyTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|-",
            "OmittedPlacementTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|-",
        ],
        "a conditional default or cluster is reported for the deployment that selects the Fargate default"
    );
    assert_eq!(
        finding_anchors(template, &["E3713"]),
        [
            "AssociationDefaultTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|106:13",
            "ConditionalClusterTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|95:13",
            "ConditionalDefaultTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|84:13",
            "EmptyStrategyTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|73:13",
            "OmittedPlacementTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|62:13",
        ]
    );
}

#[test]
fn cluster_default_strategy_findings_merge_service_cluster_and_association_conditions() {
    let template = r#"
Parameters:
  Environment: {Type: String, AllowedValues: [development, production]}
  Tier: {Type: String, AllowedValues: [gold, silver]}
  AsgProviderName: {Type: String}
  ClusterName: {Type: String}
Conditions:
  IsProduction: !Equals [!Ref Environment, production]
  HasCluster: !Equals [!Ref Tier, gold]
Resources:
  FargateCluster:
    Type: AWS::ECS::Cluster
    Properties:
      DefaultCapacityProviderStrategy: [{CapacityProvider: FARGATE, Weight: 1}]
  GatedCluster:
    Type: AWS::ECS::Cluster
    Condition: HasCluster
    Properties:
      DefaultCapacityProviderStrategy:
        - {CapacityProvider: FARGATE_SPOT, Base: 1}
        - {CapacityProvider: !Ref AsgProviderName, Weight: !If [IsProduction, 1, 0]}
  AssociatedCluster: {Type: AWS::ECS::Cluster}
  AssociatedClusterProviders:
    Type: AWS::ECS::ClusterCapacityProviderAssociations
    Condition: IsProduction
    Properties:
      Cluster: !Ref AssociatedCluster
      DefaultCapacityProviderStrategy: [{CapacityProvider: FARGATE, Weight: 1}]
  TwiceAssociatedCluster: {Type: AWS::ECS::Cluster}
  FirstTwiceAssociatedClusterProviders:
    Type: AWS::ECS::ClusterCapacityProviderAssociations
    Properties:
      Cluster: !Ref TwiceAssociatedCluster
      DefaultCapacityProviderStrategy: [{CapacityProvider: FARGATE, Weight: 1}]
  SecondTwiceAssociatedClusterProviders:
    Type: AWS::ECS::ClusterCapacityProviderAssociations
    Properties:
      Cluster: !Ref TwiceAssociatedCluster
      DefaultCapacityProviderStrategy: [{CapacityProvider: FARGATE_SPOT, Weight: 1}]
  TwiceAssociatedTaskDefinition:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions: [{Name: app, Image: nginx, LogConfiguration: {LogDriver: fluentd}}]
  TwiceAssociatedService:
    Type: AWS::ECS::Service
    Properties:
      Cluster: !Ref TwiceAssociatedCluster
      TaskDefinition: !Ref TwiceAssociatedTaskDefinition
  RemovedLaunchTypeTaskDefinition:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions: [{Name: app, Image: nginx, LogConfiguration: {LogDriver: json-file}}]
  ConditionalEmptyStrategyTaskDefinition:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions: [{Name: app, Image: nginx, LogConfiguration: {LogDriver: syslog}}]
  GatedClusterTaskDefinition:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions: [{Name: app, Image: nginx, LogConfiguration: {LogDriver: journald}}]
  ConditionalAssociationTaskDefinition:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions: [{Name: app, Image: nginx, LogConfiguration: {LogDriver: gelf}}]
  RemovedLaunchTypeService:
    Type: AWS::ECS::Service
    Properties:
      Cluster: !Ref FargateCluster
      TaskDefinition: !Ref RemovedLaunchTypeTaskDefinition
      LaunchType: !If [IsProduction, !Ref AWS::NoValue, EC2]
  ConditionalEmptyStrategyService:
    Type: AWS::ECS::Service
    Properties:
      Cluster: !Ref FargateCluster
      TaskDefinition: !Ref ConditionalEmptyStrategyTaskDefinition
      CapacityProviderStrategy: !If [IsProduction, [], [{CapacityProvider: !Ref AsgProviderName, Weight: 1}]]
  GatedClusterService:
    Type: AWS::ECS::Service
    Properties:
      Cluster: !If [HasCluster, !Ref GatedCluster, !Ref ClusterName]
      TaskDefinition: !Ref GatedClusterTaskDefinition
  ConditionalAssociationService:
    Type: AWS::ECS::Service
    Properties:
      Cluster: !Ref AssociatedCluster
      TaskDefinition: !Ref ConditionalAssociationTaskDefinition
"#;
    let findings = findings_identical_across_engines(template, &["E3713"]);
    assert_eq!(
        findings,
        [
            unsupported_fargate_log_driver_finding("ConditionalAssociationTaskDefinition", "gelf"),
            unsupported_fargate_log_driver_finding("ConditionalEmptyStrategyTaskDefinition", "syslog"),
            unsupported_fargate_log_driver_finding("GatedClusterTaskDefinition", "journald"),
            unsupported_fargate_log_driver_finding("RemovedLaunchTypeTaskDefinition", "json-file"),
        ]
    );
    assert_eq!(
        finding_scenarios(template, &["E3713"]),
        [
            "ConditionalAssociationTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|\
             IsProduction=true",
            "ConditionalEmptyStrategyTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|\
             IsProduction=true",
            "GatedClusterTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|\
             HasCluster=true,IsProduction=true",
            "RemovedLaunchTypeTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|\
             IsProduction=true",
        ],
        "each finding holds only where the service, its cluster, the default source and a positive weight all \
         apply, and a cluster two associations name has no known default"
    );
}

#[test]
fn cluster_own_defaults_are_reported_only_where_no_partly_attributed_association_can_redefine_them() {
    let template =
        include_str!("../../resources/templates/bad/E3713_cluster_default_with_partly_attributed_association.yaml");
    let findings = findings_identical_across_engines(template, &["E3713"]);
    assert_eq!(
        findings,
        [
            unsupported_fargate_log_driver_finding("SharedNameTaskDefinition", "json-file"),
            unsupported_fargate_log_driver_finding("UnnamedTaskDefinition", "syslog"),
        ]
    );
    assert_eq!(
        finding_scenarios(template, &["E3713"]),
        [
            "SharedNameTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|IsProduction=true",
            "UnnamedTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|IsProduction=true",
        ],
        "an association naming a cluster name or parameter when IsProduction is false may redefine either default \
         there, so only the deployment where both associations name other clusters is reported"
    );
}

#[test]
fn association_defaults_are_reported_under_the_deployments_that_select_each_cluster() {
    let template = include_str!("../../resources/templates/bad/E3713_conditional_association_cluster_reference.yaml");
    let findings = findings_identical_across_engines(template, &["E3713"]);
    assert_eq!(
        findings,
        [
            unsupported_fargate_log_driver_finding("ProductionTaskDefinition", "json-file"),
            unsupported_fargate_log_driver_finding("StagingTaskDefinition", "syslog"),
        ]
    );
    assert_eq!(
        finding_scenarios(template, &["E3713"]),
        [
            "ProductionTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|IsProduction=true",
            "StagingTaskDefinition|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|IsProduction=false",
        ],
        "the association sets each cluster's default only in the deployment whose Cluster branch names it"
    );
}

#[test]
fn a_partly_attributed_association_leaves_another_cluster_default_known_only_where_it_names_a_declared_cluster() {
    let template_with_association_cluster = |association_cluster: &str| {
        format!(
            "
Parameters:
  Environment: {{Type: String, AllowedValues: [development, production]}}
  AsgProviderName: {{Type: String}}
  ExistingCluster: {{Type: String}}
Conditions:
  A: !Equals [!Ref Environment, production]
Resources:
  TdB:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions: [{{Name: app, Image: nginx, LogConfiguration: {{LogDriver: json-file}}}}]
  ClusterX: {{Type: AWS::ECS::Cluster}}
  ClusterB:
    Type: AWS::ECS::Cluster
    Properties:
      ClusterName: shared-name
      DefaultCapacityProviderStrategy: [{{CapacityProvider: FARGATE, Weight: 1}}]
  Association:
    Type: AWS::ECS::ClusterCapacityProviderAssociations
    Properties:
      Cluster: {association_cluster}
      DefaultCapacityProviderStrategy: [{{CapacityProvider: !Ref AsgProviderName, Weight: 1}}]
  ServiceB:
    Type: AWS::ECS::Service
    Properties: {{Cluster: !Ref ClusterB, TaskDefinition: !Ref TdB}}
"
        )
    };
    let cluster_b_finding = "TdB|Properties.ContainerDefinitions.0.LogConfiguration.LogDriver|A=true";
    for (association_cluster, expected_scenarios) in [
        ("!If [A, !Ref ClusterX, shared-name]", vec![cluster_b_finding]),
        ("!If [A, !Ref ClusterX, !Ref ExistingCluster]", vec![cluster_b_finding]),
        ("!Ref ExistingCluster", vec![]),
    ] {
        let template = template_with_association_cluster(association_cluster);
        findings_identical_across_engines(&template, &["E3713"]);
        assert_eq!(
            finding_scenarios(&template, &["E3713"]),
            expected_scenarios,
            "ClusterB's own default is known only where the association names {association_cluster} as ClusterX"
        );
    }
}

#[test]
fn associations_sparing_a_cluster_under_opposite_condition_values_leave_its_default_unknown_in_every_engine() {
    let template = r#"
Parameters:
  Environment: {Type: String, AllowedValues: [development, production]}
  AsgProviderName: {Type: String}
Conditions:
  A: !Equals [!Ref Environment, production]
Resources:
  TdB:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions: [{Name: app, Image: nginx, LogConfiguration: {LogDriver: json-file}}]
  ClusterX: {Type: AWS::ECS::Cluster}
  ClusterB:
    Type: AWS::ECS::Cluster
    Properties:
      DefaultCapacityProviderStrategy: [{CapacityProvider: FARGATE, Weight: 1}]
  FirstAssociation:
    Type: AWS::ECS::ClusterCapacityProviderAssociations
    Properties:
      Cluster: !If [A, !Ref ClusterX, some-name]
      DefaultCapacityProviderStrategy: [{CapacityProvider: !Ref AsgProviderName, Weight: 1}]
  SecondAssociation:
    Type: AWS::ECS::ClusterCapacityProviderAssociations
    Properties:
      Cluster: !If [A, other-name, !Ref ClusterX]
      DefaultCapacityProviderStrategy: [{CapacityProvider: !Ref AsgProviderName, Weight: 1}]
  ServiceB:
    Type: AWS::ECS::Service
    Properties: {Cluster: !Ref ClusterB, TaskDefinition: !Ref TdB}
"#;
    let (rego, cel) = engines();
    let composite = CompositeEngine::new(CompositeEngineConfig::default()).unwrap();
    for (engine_name, engine) in [("rego", &rego as &dyn ValidationEngine), ("cel", &cel), ("composite", &composite)] {
        assert_eq!(
            selected_findings_with_spans(engine, template, &["E3713"]),
            Vec::<String>::new(),
            "{engine_name}: in every deployment one association may name ClusterB, so its default is unknown"
        );
    }
}

#[test]
fn services_whose_cluster_default_strategy_is_not_a_known_fargate_placement_are_not_reported() {
    for template in [
        include_str!("../../resources/templates/good/E3713_cluster_default_strategy_places_no_fargate_task.yaml"),
        include_str!(
            "../../resources/templates/good/E3713_cluster_default_strategy_with_unattributed_association.yaml"
        ),
    ] {
        let findings = findings_identical_across_engines(template, &["E3713"]);
        assert!(
            findings.is_empty(),
            "a default without a Fargate placement, a launch type or strategy of the service, an external or default \
             cluster, a default set on the cluster and by an association, or an unattributed association places no \
             known Fargate task: {findings:?}"
        );
    }
}

#[test]
fn launch_template_security_groups_outside_every_subnet_vpc_are_reported() {
    let template = include_str!("../../resources/templates/bad/E3714_launch_template_security_group_other_vpc.yaml");
    let findings = findings_identical_across_engines(template, &["E3714"]);

    let expected: Vec<String> = [
        ("ConditionalDeclaredVpcSecurityGroup", "VpcB", "VpcA"),
        ("ConditionalVpcSecurityGroup", "vpc-33333333", "vpc-22222222"),
        ("GetAttSecurityGroupB", "VpcB", "VpcA"),
        ("LiteralVpcSecurityGroup", "vpc-11111111", "vpc-22222222"),
        ("ProductionSecurityGroupB", "VpcB", "VpcA"),
        ("SecondSubnetSecurityGroup", "VpcB", "VpcA"),
        ("SecurityGroupB", "VpcB", "VpcA"),
    ]
    .iter()
    .map(|(security_group, security_group_vpc, subnet_vpc)| {
        format!(
            "E3714|Error|{security_group}|Properties.VpcId|Security group VPC '{security_group_vpc}' does not match \
             VPC '{subnet_vpc}' of a subnet in the same launch template|Use security groups and subnets from the \
             same VPC"
        )
    })
    .collect();
    assert_eq!(findings, expected, "every security group is compared with every network interface subnet");
    assert_eq!(
        finding_anchors(template, &["E3714"]),
        [
            "ConditionalDeclaredVpcSecurityGroup|Properties.VpcId|66:38",
            "ConditionalVpcSecurityGroup|Properties.VpcId|61:33",
            "GetAttSecurityGroupB|Properties.VpcId|46:7",
            "LiteralVpcSecurityGroup|Properties.VpcId|56:7",
            "ProductionSecurityGroupB|Properties.VpcId|71:7",
            "SecondSubnetSecurityGroup|Properties.VpcId|51:7",
            "SecurityGroupB|Properties.VpcId|41:7",
        ],
        "a conditional VpcId is anchored at the branch outside the subnet VPC"
    );
    assert_eq!(
        finding_scenarios(template, &["E3714"]),
        [
            "ConditionalDeclaredVpcSecurityGroup|Properties.VpcId|IsProduction=true",
            "ConditionalVpcSecurityGroup|Properties.VpcId|IsProduction=true",
            "GetAttSecurityGroupB|Properties.VpcId|-",
            "LiteralVpcSecurityGroup|Properties.VpcId|-",
            "ProductionSecurityGroupB|Properties.VpcId|IsProduction=true",
            "SecondSubnetSecurityGroup|Properties.VpcId|-",
            "SecurityGroupB|Properties.VpcId|-",
        ],
        "a condition selecting the VPC, the declared VPC, or the security group is reported for the deployment it \
         selects"
    );
}

#[test]
fn launch_template_security_groups_in_the_subnet_vpc_or_uncomparable_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E3714_launch_template_security_group_same_vpc.yaml");
    let findings = findings_identical_across_engines(template, &["E3714"]);
    assert!(
        findings.is_empty(),
        "no security group is provably outside its subnet's VPC in a reachable deployment, and mutually exclusive \
         branches are never paired: {findings:?}"
    );
}

#[test]
fn scenario_aware_rules_carry_the_resource_condition_and_never_pair_contradicting_branches() {
    let template = r#"
Parameters:
  Environment:
    Type: String
    AllowedValues: [development, production]
Conditions:
  IsProduction: !Equals [!Ref Environment, production]
  IsDevelopment: !Equals [!Ref Environment, development]
Resources:
  Cluster:
    Type: AWS::RDS::DBCluster
    Properties:
      Engine: aurora-mysql
      ManageMasterUserPassword: true
      MasterUsername: admin
      StorageEncrypted: !If [IsProduction, true, false]
  AgreeingInstance:
    Type: AWS::RDS::DBInstance
    Properties:
      DBClusterIdentifier: !Ref Cluster
      DBInstanceClass: db.r6g.large
      Engine: aurora-mysql
      StorageEncrypted: !If [IsDevelopment, false, true]
  ProductionOnlyInstance:
    Type: AWS::RDS::DBInstance
    Condition: IsProduction
    Properties:
      DBClusterIdentifier: !Ref Cluster
      DBInstanceClass: db.r6g.large
      Engine: aurora-mysql
      StorageEncrypted: false
"#;
    let findings = findings_identical_across_engines(template, &["E3709"]);
    assert_eq!(
        findings,
        ["E3709|Error|ProductionOnlyInstance|Properties.StorageEncrypted|StorageEncrypted false does not match \
             DBCluster 'Cluster', which is encrypted|Remove StorageEncrypted from the DB instance or set it to \
             match its DB cluster"],
        "an instance that agrees with the cluster under every satisfiable assignment is not reported"
    );
    assert_eq!(
        finding_scenarios(template, &["E3709"]),
        ["ProductionOnlyInstance|Properties.StorageEncrypted|IsProduction=true"],
        "the resource condition is part of the deployment witness"
    );
}

#[test]
fn cross_resource_rules_do_not_add_generic_gather_findings() {
    let templates = [
        include_str!("../../resources/templates/bad/E3709_rds_instance_cluster_storage_encryption_mismatch.yaml"),
        include_str!("../../resources/templates/bad/E3711_listener_rule_geneve_target_group.yaml"),
        include_str!("../../resources/templates/bad/E3712_target_tracking_fixed_size_group.yaml"),
        include_str!("../../resources/templates/bad/E3713_fargate_service_unsupported_log_driver.yaml"),
        include_str!("../../resources/templates/bad/E3714_launch_template_security_group_other_vpc.yaml"),
    ];
    for template in templates {
        let findings = findings_identical_across_engines(template, &["E3048", "E3720"]);
        assert!(findings.is_empty(), "a dedicated cross-resource finding must not be duplicated: {findings:?}");
    }
}

#[test]
fn alarm_period_rule_reports_only_periods_cloudwatch_rejects() {
    let invalid = include_str!("../../resources/templates/bad/E3615_alarm_period.yaml");
    let valid = include_str!("../../resources/templates/good/E3615_alarm_period_valid_values.yaml");
    let (rego, cel) = engines();

    let rego_findings = selected_findings(&rego, invalid, &["E3615"]);
    let cel_findings = selected_findings(&cel, invalid, &["E3615"]);
    assert_eq!(rego_findings, cel_findings, "alarm period diagnostics must be identical");
    assert_eq!(
        rego_findings,
        ["E3615|Error|PeriodNotAllowed|Properties.Period|50 is not one of [10, 20, 30, 60] or a multiple of 60|Set \
          Period to 10, 20, 30, 60 or a multiple of 60 seconds"],
        "{rego_findings:?}"
    );
    assert!(selected_findings(&rego, valid, &["E3615"]).is_empty(), "accepted periods must not be reported");
    assert!(selected_findings(&cel, valid, &["E3615"]).is_empty(), "accepted periods must not be reported");
}

#[test]
fn ebs_iops_rules_are_owned_once_per_resource_type() {
    let template = r#"
Resources:
  Instance:
    Type: AWS::EC2::Instance
    Properties:
      ImageId: ami-12345678
      BlockDeviceMappings:
        - DeviceName: /dev/sda1
          Ebs:
            VolumeType: io1
  LaunchConfiguration:
    Type: AWS::AutoScaling::LaunchConfiguration
    Properties:
      ImageId: ami-12345678
      InstanceType: t3.micro
      BlockDeviceMappings:
        - DeviceName: /dev/sda1
          Ebs:
            VolumeType: io2
  LaunchTemplate:
    Type: AWS::EC2::LaunchTemplate
    Properties:
      LaunchTemplateData:
        BlockDeviceMappings:
          - DeviceName: /dev/sda1
            Ebs:
              VolumeType: io1
  Fleet:
    Type: AWS::EC2::SpotFleet
    Properties:
      SpotFleetRequestConfigData:
        IamFleetRole: arn:aws:iam::123456789012:role/fleet
        TargetCapacity: 1
        LaunchSpecifications:
          - ImageId: ami-12345678
            InstanceType: t3.micro
            BlockDeviceMappings:
              - DeviceName: /dev/sda1
                Ebs:
                  VolumeType: gp3
                  Iops: 90000
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E3671", "W3672"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E3671", "W3672"]);

    assert_eq!(rego_findings, cel_findings, "EBS Iops diagnostics must be identical, spans included");
    let owners: Vec<&str> = rego_findings
        .iter()
        .map(|finding| finding.split('|').next().expect("a finding starts with its rule id"))
        .collect();
    assert_eq!(
        rego_findings.len(),
        4,
        "each mapping is reported once, by the rule its resource type belongs to: {rego_findings:?}"
    );
    assert!(
        rego_findings.iter().any(|finding| finding.starts_with("E3671|") && finding.contains("|Instance|")),
        "{rego_findings:?}"
    );
    assert!(
        rego_findings.iter().any(|finding| finding.starts_with("E3671|") && finding.contains("|LaunchConfiguration|")),
        "{rego_findings:?}"
    );
    assert!(
        rego_findings.iter().any(|finding| finding.starts_with("W3672|") && finding.contains("|LaunchTemplate|")),
        "{rego_findings:?}"
    );
    assert!(
        rego_findings.iter().any(|finding| finding.starts_with("W3672|") && finding.contains("|Fleet|")),
        "{rego_findings:?}"
    );
    assert_eq!(owners.iter().filter(|owner| **owner == "E3671").count(), 2, "{rego_findings:?}");
}

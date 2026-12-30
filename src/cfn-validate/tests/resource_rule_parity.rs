use cel_engine::CelEngine;
use composite_engine::CompositeEngine;
use diagnostics::{Diagnostic, ReportStatus};
use rego_engine::RegoEngine;
use rules::{FilterConfig, RuleFilterConfig};
use schema_validator::SchemaValidator;
use std::collections::HashMap;
use template_model::PseudoParameterOverrides;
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

fn findings_from_all_engines(template: &str, rule_ids: &[&str]) -> [Vec<String>; 3] {
    let rego = RegoEngine::new(EngineConfig::default()).unwrap();
    let cel = CelEngine::new(EngineConfig::default()).unwrap();
    let composite = CompositeEngine::new(CompositeEngineConfig::default()).unwrap();
    [
        selected_findings_with_spans(&rego, template, rule_ids),
        selected_findings_with_spans(&cel, template, rule_ids),
        selected_findings_with_spans(&composite, template, rule_ids),
    ]
}

fn fixture(relative_path: &str) -> String {
    std::fs::read_to_string(resources::templates_dir().join(relative_path)).expect("fixture must be readable")
}

#[test]
fn spotfleet_virtual_name_requires_ebs_in_the_same_reachable_scenario() {
    let template = r#"
Parameters:
  UseEbs: {Type: String, AllowedValues: ['true', 'false']}
  VolumeMode: {Type: String}
  OuterMode: {Type: String}
Conditions:
  AttachEbs: !Equals [!Ref UseEbs, 'true']
  LargeVolume: !Equals [!Ref VolumeMode, large]
  AlternateName: !Equals [!Ref VolumeMode, alternate]
  SameInvalidName: !Equals [!Ref VolumeMode, same]
  Outer: !Equals [!Ref OuterMode, enabled]
  CreateFleet: !Equals [!Ref OuterMode, create]
Resources:
  Fleet:
    Type: AWS::EC2::SpotFleet
    Condition: CreateFleet
    Properties:
      SpotFleetRequestConfigData:
        IamFleetRole: arn:aws:iam::123456789012:role/spot-fleet
        TargetCapacity: 1
        LaunchSpecifications:
          - ImageId: ami-0123456789abcdef0
            InstanceType: t3.micro
            BlockDeviceMappings:
              - DeviceName: /dev/sdb
                Ebs: !If [AttachEbs, {VolumeSize: 8}, !Ref AWS::NoValue]
                VirtualName: !If [AttachEbs, !Ref AWS::NoValue, ephemeral0]
              - DeviceName: /dev/sdc
                Ebs: {VolumeSize: 8}
                VirtualName: ephemeral1
              - DeviceName: /dev/sdd
                Ebs: !If [AttachEbs, {VolumeSize: 8}, !Ref AWS::NoValue]
                VirtualName: !If [AttachEbs, ephemeral2, !Ref AWS::NoValue]
              - DeviceName: /dev/sde
                VirtualName: !If [AttachEbs, invalid-ephemeral-name, !Ref AWS::NoValue]
              - DeviceName: /dev/sdf
                Ebs:
                  VolumeSize: !If [LargeVolume, 16, 8]
                VirtualName: ephemeral4
              - DeviceName: /dev/sdg
                Ebs: {VolumeSize: 8}
                VirtualName: !If [AlternateName, ephemeral5, ephemeral6]
              - DeviceName: /dev/sdh
                VirtualName: !If [SameInvalidName, invalid-same-name, invalid-same-name]
  OuterFleet:
    Type: AWS::EC2::SpotFleet
    Properties:
      SpotFleetRequestConfigData:
        IamFleetRole: arn:aws:iam::123456789012:role/spot-fleet
        TargetCapacity: 1
        LaunchSpecifications: !If
          - Outer
          - - ImageId: ami-0123456789abcdef0
              InstanceType: t3.micro
              BlockDeviceMappings:
                - DeviceName: /dev/sdb
                  Ebs: {VolumeSize: 8}
                  VirtualName: outer-ephemeral
          - - ImageId: ami-0123456789abcdef0
              InstanceType: t3.micro
              BlockDeviceMappings:
                - DeviceName: /dev/sdb
                  VirtualName: outer-invalid-name
"#;
    let rego = RegoEngine::new(EngineConfig::default()).unwrap();
    let cel = CelEngine::new(EngineConfig::default()).unwrap();
    let composite = CompositeEngine::new(CompositeEngineConfig::default()).unwrap();
    let run = |engine: &dyn ValidationEngine| {
        selected_diagnostics_with_config(engine, template, &["W3698", "E3715"], ValidateConfig::default())
    };
    let rego_diagnostics = run(&rego);
    let cel_diagnostics = run(&cel);
    let composite_diagnostics = run(&composite);
    assert_eq!(
        serde_json::to_value(&rego_diagnostics).unwrap(),
        serde_json::to_value(&cel_diagnostics).unwrap(),
        "conditional block-device findings must match in rule, scenario, span, path, severity, and message"
    );
    assert_eq!(
        serde_json::to_value(&cel_diagnostics).unwrap(),
        serde_json::to_value(&composite_diagnostics).unwrap(),
        "Composite must track CEL for conditional block-device findings"
    );
    assert_eq!(rego_diagnostics.len(), 8, "expected four unconditional and four conditional findings");
    let resource_world = HashMap::from([("CreateFleet".to_string(), true)]);
    let conditional_world = HashMap::from([("AttachEbs".to_string(), true), ("CreateFleet".to_string(), true)]);
    for (rule_id, path) in [
        ("W3698", "Properties.SpotFleetRequestConfigData.LaunchSpecifications.0.BlockDeviceMappings.2.VirtualName"),
        ("E3715", "Properties.SpotFleetRequestConfigData.LaunchSpecifications.0.BlockDeviceMappings.3.VirtualName"),
    ] {
        let finding = rego_diagnostics
            .iter()
            .find(|diagnostic| diagnostic.rule_id == rule_id && diagnostic.property_path.as_deref() == Some(path))
            .unwrap_or_else(|| panic!("missing {rule_id} at {path}: {rego_diagnostics:?}"));
        assert_eq!(finding.condition_scenario, Some(conditional_world.clone()));
        assert!(finding.location.is_some());
    }
    for (rule_id, path, message) in [
        (
            "W3698",
            "Properties.SpotFleetRequestConfigData.LaunchSpecifications.0.BlockDeviceMappings.4.VirtualName",
            "nested Ebs values do not control Ebs presence",
        ),
        (
            "W3698",
            "Properties.SpotFleetRequestConfigData.LaunchSpecifications.0.BlockDeviceMappings.5.VirtualName",
            "VirtualName value branches do not control VirtualName presence",
        ),
        (
            "E3715",
            "Properties.SpotFleetRequestConfigData.LaunchSpecifications.0.BlockDeviceMappings.6.VirtualName",
            "equal VirtualName value branches do not control the format violation",
        ),
    ] {
        let finding = rego_diagnostics
            .iter()
            .find(|diagnostic| diagnostic.rule_id == rule_id && diagnostic.property_path.as_deref() == Some(path))
            .unwrap_or_else(|| panic!("missing unconditional {rule_id} at {path}: {rego_diagnostics:?}"));
        assert_eq!(finding.condition_scenario, Some(resource_world.clone()), "{message}");
        assert!(finding.location.is_some());
    }

    for (rule_id, outer_value, source_value) in
        [("W3698", true, "outer-ephemeral"), ("E3715", false, "outer-invalid-name")]
    {
        let path = "Properties.SpotFleetRequestConfigData.LaunchSpecifications.0.BlockDeviceMappings.0.VirtualName";
        let finding = rego_diagnostics
            .iter()
            .find(|diagnostic| {
                diagnostic.rule_id == rule_id
                    && diagnostic.resource_logical_id() == Some("OuterFleet")
                    && diagnostic.property_path.as_deref() == Some(path)
            })
            .unwrap_or_else(|| panic!("missing outer-branch {rule_id}: {rego_diagnostics:?}"));
        assert_eq!(finding.condition_scenario, Some(HashMap::from([("Outer".to_string(), outer_value)])));
        let (line_index, line) = template
            .lines()
            .enumerate()
            .find(|(_, line)| line.contains(source_value))
            .expect("the source line is present");
        let expected_line = u32::try_from(line_index + 1).unwrap();
        let expected_column =
            u32::try_from(line.find("VirtualName").expect("the property key is present") + 1).unwrap();
        let location = finding.location.expect("the finding has an exact source location");
        assert_eq!(location.start_line, expected_line, "{rule_id} must point to the authored property line");
        assert_eq!(location.start_column, expected_column, "{rule_id} must point to the VirtualName key");
    }
}

#[test]
fn schema_dependency_composition_is_decided_per_condition_world() {
    let invalid = fixture("bad/F3018_conditional_required_novalue.yaml");
    let valid = fixture("good/iam_valid.yaml");
    let rego = RegoEngine::new(EngineConfig::default()).unwrap();
    let cel = CelEngine::new(EngineConfig::default()).unwrap();
    let composite = CompositeEngine::new(CompositeEngineConfig::default()).unwrap();
    let run = |engine: &dyn ValidationEngine, template: &str| {
        selected_diagnostics_with_config(engine, template, &["F3018"], ValidateConfig::default())
    };

    let rego_diagnostics = run(&rego, &invalid);
    let cel_diagnostics = run(&cel, &invalid);
    let composite_diagnostics = run(&composite, &invalid);
    assert_eq!(serde_json::to_value(&rego_diagnostics).unwrap(), serde_json::to_value(&cel_diagnostics).unwrap());
    assert_eq!(serde_json::to_value(&cel_diagnostics).unwrap(), serde_json::to_value(&composite_diagnostics).unwrap());
    let workload_diagnostics: Vec<_> = rego_diagnostics
        .iter()
        .filter(|diagnostic| {
            matches!(diagnostic.resource_logical_id(), Some("ConditionalWorkloadProvider" | "InvalidWorkloadProvider"))
        })
        .collect();
    assert_eq!(workload_diagnostics.len(), 2, "each invalid dependency world must be reported: {rego_diagnostics:?}");

    let conditional = workload_diagnostics
        .iter()
        .find(|diagnostic| diagnostic.resource_logical_id() == Some("ConditionalWorkloadProvider"))
        .expect("the ACCOUNT branch violates the dependency composition");
    assert_eq!(conditional.property_path.as_deref(), Some("Properties"));
    assert_eq!(conditional.condition_scenario, Some(HashMap::from([("UseInlineTemplate".to_string(), false)])));
    let literal = workload_diagnostics
        .iter()
        .find(|diagnostic| diagnostic.resource_logical_id() == Some("InvalidWorkloadProvider"))
        .expect("the literal ACCOUNT scope violates the dependency composition");
    assert!(literal.condition_scenario.is_none());

    for engine in [&rego as &dyn ValidationEngine, &cel, &composite] {
        assert!(run(engine, &valid).is_empty(), "the ORGANIZATION control must satisfy one branch");
    }
}

#[test]
fn batch_capacity_unit_constraint_ignores_unrelated_dynamic_maximum() {
    let template = r#"
Parameters:
  MaximumCapacity: {Type: Number}
  CapacityUnit: {Type: String}
Resources:
  InvalidEnvironment:
    Type: AWS::Batch::ServiceEnvironment
    Properties:
      ServiceEnvironmentType: SAGEMAKER_TRAINING
      CapacityLimits:
        - {CapacityUnit: !Ref CapacityUnit, MaxCapacity: !Ref MaximumCapacity}
        - {CapacityUnit: NUM_INSTANCES, MaxCapacity: !Ref MaximumCapacity}
        - {CapacityUnit: ml.m5.large, MaxCapacity: !Ref MaximumCapacity}
  UndecidableEnvironment:
    Type: AWS::Batch::ServiceEnvironment
    Properties:
      ServiceEnvironmentType: SAGEMAKER_TRAINING
      CapacityLimits:
        - {CapacityUnit: !Ref CapacityUnit, MaxCapacity: !Ref MaximumCapacity}
        - {CapacityUnit: NUM_INSTANCES, MaxCapacity: !Ref MaximumCapacity}
  ValidEnvironment:
    Type: AWS::Batch::ServiceEnvironment
    Properties:
      ServiceEnvironmentType: SAGEMAKER_TRAINING
      CapacityLimits:
        - {CapacityUnit: NUM_INSTANCES, MaxCapacity: !Ref MaximumCapacity}
"#;
    for findings in findings_from_all_engines(template, &["F3002"]) {
        assert_eq!(
            findings.len(),
            1,
            "mixed capacity units must be rejected without flagging the single-family control: {findings:?}"
        );
        assert!(findings[0].contains("|InvalidEnvironment|Properties.CapacityLimits|"), "{findings:?}");
    }
}

#[test]
fn lambda_permission_known_principal_rejects_an_unmapped_resource_type() {
    let template = fixture("bad/lambda_permission_principal.yaml");
    for findings in findings_from_all_engines(&template, &["W3664"]) {
        assert!(
            findings.iter().any(|finding| {
                finding.contains("|UnknownService|Properties.SourceArn|")
                    && finding.contains("AWS::SQS::Queue")
                    && finding.contains("sns.amazonaws.com")
            }),
            "a known SNS principal must reject a queue SourceArn: {findings:?}"
        );
    }

    let returned_string_controls = r#"
Resources:
  Queue: {Type: AWS::SQS::Queue}
  RuleArnParameter:
    Type: AWS::SSM::Parameter
    Properties:
      Type: String
      Value: arn:aws:events:us-east-1:123456789012:rule/example
  ArnProvider:
    Type: Custom::ArnProvider
    Properties:
      ServiceToken: arn:aws:lambda:us-east-1:123456789012:function:provider
  QueuePermission:
    Type: AWS::Lambda::Permission
    Properties:
      Action: lambda:InvokeFunction
      FunctionName: consumer
      SourceArn: !GetAtt Queue.Arn
      Principal: sns.amazonaws.com
  ParameterPermission:
    Type: AWS::Lambda::Permission
    Properties:
      Action: lambda:InvokeFunction
      FunctionName: consumer
      SourceArn: !GetAtt RuleArnParameter.Value
      Principal: sns.amazonaws.com
  CustomPermission:
    Type: AWS::Lambda::Permission
    Properties:
      Action: lambda:InvokeFunction
      FunctionName: consumer
      SourceArn: !GetAtt ArnProvider.Arn
      Principal: sns.amazonaws.com
"#;
    for findings in findings_from_all_engines(returned_string_controls, &["W3664"]) {
        assert_eq!(findings.len(), 1, "arbitrary SSM and custom return values must stay conservative: {findings:?}");
        assert!(
            findings[0].contains("|QueuePermission|Properties.SourceArn|") && findings[0].contains("AWS::SQS::Queue"),
            "{findings:?}"
        );
    }
}

#[test]
fn tcp_and_udp_negative_ports_report_the_invalid_endpoint() {
    let template = fixture("bad/E3688_minus_one_port_pairs.yaml");
    let rego = RegoEngine::new(EngineConfig::default()).unwrap();
    let cel = CelEngine::new(EngineConfig::default()).unwrap();
    let composite = CompositeEngine::new(CompositeEngineConfig::default()).unwrap();
    for engine in [&rego as &dyn ValidationEngine, &cel, &composite] {
        let diagnostics =
            selected_diagnostics_with_config(engine, &template, &["F3034", "E3688"], ValidateConfig::default());
        let pair_findings: Vec<_> = diagnostics.iter().filter(|diagnostic| diagnostic.rule_id == "E3688").collect();
        assert_eq!(pair_findings.len(), 1, "TCP and UDP endpoints must not get contradictory pair guidance");
        assert_eq!(pair_findings[0].resource_logical_id(), Some("StandaloneIcmpIngress"));
        for diagnostic in diagnostics.iter().filter(|diagnostic| {
            diagnostic.rule_id == "F3034" && diagnostic.message.contains("minimum TCP or UDP port of 0")
        }) {
            let serialized = serde_json::to_value(diagnostic).unwrap();
            assert_eq!(serialized.pointer("/context/actualValue"), Some(&serde_json::json!(-1)));
            assert_eq!(serialized.pointer("/context/extra/minimum"), Some(&serde_json::json!(0)));
        }
    }
}

#[test]
fn every_dedicated_extension_target_has_an_executable_owner() {
    let contracts: serde_json::Value =
        serde_json::from_str(include_str!("../../data-source/handwritten/dedicated_extension_digests.json")).unwrap();
    let mut templates = std::collections::BTreeMap::new();
    for (rule, contract) in contracts.as_object().unwrap() {
        for (target, case) in contract["cases"].as_object().unwrap() {
            let [template, resource, path]: [String; 3] = serde_json::from_value(case.clone()).unwrap();
            templates.entry(template).or_insert_with(Vec::new).push((rule, target, resource, path));
        }
    }
    let (rego, cel) = engines();
    let validator = SchemaValidator::default();
    for (template, cases) in templates {
        let bytes = std::fs::read(resources::templates_dir().join(&template)).unwrap();
        let model = std::sync::Arc::new(template_model::SemanticModel::from_bytes(&bytes).unwrap());
        let config = ValidateConfig {
            filters: FilterConfig::new(
                RuleFilterConfig {
                    ids: cases.iter().map(|(rule, ..)| (*rule).clone()).collect(),
                    ..Default::default()
                },
                RuleFilterConfig::default(),
            ),
            ..Default::default()
        };
        let rego_findings = rego.evaluate_rules(&model, &config).unwrap();
        let cel_findings = cel.evaluate_rules(&model, &config).unwrap();
        let schema_findings = validator.validate(&model, None).diagnostics;
        for (rule, target, resource, path) in cases {
            let mut target_segments = target.split('/');
            let resource_type = target_segments.next().unwrap();
            // These gather rules report at the target of the specified reference, not at the caller.
            let reference = match rule.as_str() {
                "E3054" => Some("Properties.TaskDefinition"),
                "E3505" => Some("Properties.EventSourceArn"),
                "E3698" => Some("Properties.DeploymentId"),
                "E3699" | "E3708" => Some("Properties.AuthorizerId"),
                _ => None,
            };
            if let Some(reference) = reference {
                assert!(
                    model
                        .resources_of_type(resource_type)
                        .iter()
                        .any(|name| model.follow_ref(name, reference) == Some(resource.as_str())),
                    "{rule}: {target} -> {resource}"
                );
                assert!(target_segments.next().is_none());
            } else {
                assert_eq!(model.resources[&resource].resource_type, resource_type, "{template}: {rule}/{target}");
                let mut actual = path.split('.').skip(1);
                for segment in target_segments {
                    let found = actual.next().unwrap_or("");
                    assert!(
                        segment == found || (segment == "*" && found.parse::<usize>().is_ok()),
                        "{template}: {rule}/{target} -> {path}"
                    );
                }
            }
            let assert_owner = |owner: &str, diagnostics: &[Diagnostic]| {
                assert!(
                    diagnostics.iter().any(|d| d.rule_id == *rule
                        && d.resource_logical_id() == Some(resource.as_str())
                        && d.property_path.as_deref().unwrap_or("") == path),
                    "{owner} must enforce {rule} for {target} at {template} {resource}.{path}"
                );
            };
            if rule == "E3685" && resource_type == template_model::consts::SAM_FUNCTION_TYPE {
                // SAM rejects this combination during transformation, before Lambda validation.
                assert!(model.diagnostics.iter().any(|defect| {
                    defect.rule_id == "E0001"
                        && defect.resource_id.as_deref() == Some(resource.as_str())
                        && defect.property_path.as_deref() == Some(path.as_str())
                        && defect
                            .message
                            .ends_with("Runtime, Handler, Layers cannot be present when PackageType is of type `Image`")
                }));
            } else if rule == "E3717" {
                assert_owner("schema validator", &schema_findings);
            } else {
                assert_owner("Rego", &rego_findings);
                assert_owner("CEL", &cel_findings);
            }
        }
    }
}

#[test]
fn sam_lambda_constraints_follow_effective_values_and_runtime_overrides() {
    let template = r#"
Transform: AWS::Serverless-2016-10-31
Parameters:
  Runtime: {Type: String, Default: java21}
  Value: {Type: String}
  Stage: {Type: String}
Conditions:
  Enabled: !Equals [!Ref Stage, on]
Globals:
  Function:
    Handler: index.handler
    Runtime: python3.13
Resources:
  FromGlobal:
    Type: AWS::Serverless::Function
    Properties:
      InlineCode: pass
      Environment:
        Variables:
          AWS_REGION: !If [Enabled, !Ref Value, !Ref 'AWS::NoValue']
  FromParameter:
    Type: AWS::Serverless::Function
    Properties: {InlineCode: code, Runtime: !Ref Runtime}
  Alternate:
    Type: AWS::Serverless::Function
    Properties:
      InlineCode: !If [Enabled, pass, !Ref 'AWS::NoValue']
      Runtime: !If [Enabled, python3.13, java21]
  InvalidBranch:
    Type: AWS::Serverless::Function
    Properties: {InlineCode: code, Runtime: !If [Enabled, java21, python3.13]}
"#;
    let (rego, cel) = engines();
    for engine in [&rego as &dyn ValidationEngine, &cel] {
        let run = |overrides| {
            selected_diagnostics_with_config(
                engine,
                template,
                &["E3663", "E3677"],
                ValidateConfig { parameter_overrides: overrides, ..Default::default() },
            )
        };
        let findings = run(HashMap::new());
        assert_eq!(findings.len(), 2, "{}: {findings:?}", engine.engine_name());
        for (rule, resource, path) in [
            ("E3663", "FromGlobal", "Properties.Environment.Variables.AWS_REGION"),
            ("E3677", "InvalidBranch", "Properties.Runtime"),
        ] {
            let finding = findings.iter().find(|d| d.rule_id == rule).unwrap();
            assert_eq!(finding.resource_logical_id(), Some(resource));
            assert_eq!(finding.property_path.as_deref(), Some(path));
            assert_eq!(finding.condition_scenario, Some(HashMap::from([("Enabled".into(), true)])));
        }
        let overridden = run(HashMap::from([("Runtime".into(), "java21".into())]));
        assert!(overridden.iter().any(|d| d.rule_id == "E3677" && d.resource_logical_id() == Some("FromParameter")));
    }
}

#[test]
fn sam_function_inherits_reserved_environment_keys_alongside_local_variables() {
    let template = r#"Transform: AWS::Serverless-2016-10-31
Globals:
  Function:
    Handler: index.handler
    Runtime: python3.13
    Environment:
      Variables:
        AWS_REGION: us-east-1
Resources:
  Function:
    Type: AWS::Serverless::Function
    Properties:
      InlineCode: pass
      Environment:
        Variables: {APP_MODE: production}
"#;
    for engine in findings_from_all_engines(template, &["E3663"]) {
        assert_eq!(engine.len(), 1, "{engine:?}");
        assert!(engine[0].contains("|Function|Properties.Environment.Variables.AWS_REGION|"), "{engine:?}");
        assert!(engine[0].contains("start_line: 8"), "{engine:?}");
    }
}

#[test]
fn ecs_requires_a_present_essential_container_in_each_reachable_task_definition() {
    use serde_json::json;

    let ty = "AWS::ECS::TaskDefinition";
    let task = |definitions| json!({"Type": ty, "Properties": {"ContainerDefinitions": definitions}});
    let absent = json!({"Ref": "AWS::NoValue"});
    let bad = json!({"Name": "worker", "Image": {"Ref": "Image"}, "Essential": false});
    let defaulted = json!({"Name": "main", "Image": {"Ref": "Image"}});
    let conditional = json!({"Fn::If": ["Active", [defaulted], [bad]]});
    let template = json!({
        "Parameters": {"Image": {"Type": "String"}, "Enable": {"Type": "String"},
            "Essential": {"Type": "String", "Default": "false"}},
        "Conditions": {"Active": {"Fn::Equals": [{"Ref": "Enable"}, "yes"]}},
        "Resources": {
            "Absent": {"Type": ty},
            "Empty": task(json!([])),
            "False": task(json!([bad])),
            "ImageCondition": task(json!([{
                "Image": {"Fn::If":["Active", "first:1", "second:1"]}, "Essential": false
            }])),
            "Mixed": task(json!([bad, defaulted])),
            "Strings": task(json!([{"Essential": "false"}, {"Essential": "False"}])),
            "Conditional": task(conditional.clone()),
            "Unreachable": {"Type": ty, "Condition": "Active", "Properties": {"ContainerDefinitions": conditional}},
            "UnsetEssential": task(json!([{"Essential": {"Fn::If": ["Active", false, absent]}}])),
            "OmittedContainer": task(json!([{"Fn::If": ["Active", defaulted, absent]}])),
            "Parameter": task(json!([{"Essential": {"Ref": "Essential"}}]))
        }
    })
    .to_string();
    let rego = RegoEngine::new(EngineConfig::default()).unwrap();
    let cel = CelEngine::new(EngineConfig::default()).unwrap();
    let composite = CompositeEngine::new(CompositeEngineConfig::default()).unwrap();
    let mut previous = None;
    for engine in [&rego as &dyn ValidationEngine, &cel, &composite] {
        let diagnostics = selected_diagnostics_with_config(engine, &template, &["E3042"], ValidateConfig::default());
        let mut findings: Vec<_> = diagnostics
            .iter()
            .map(|d| {
                assert_eq!(d.property_path.as_deref(), Some("Properties.ContainerDefinitions"));
                assert_eq!(d.message, "At least one essential container is required");
                assert_eq!(d.severity.as_str(), "ERROR");
                assert!(d.location.is_some());
                (d.resource_logical_id().unwrap(), d.condition_scenario.clone().unwrap_or_default())
            })
            .collect();
        findings.sort_by_key(|(resource, _)| *resource);
        let world = |active| HashMap::from([("Active".to_string(), active)]);
        assert_eq!(
            findings,
            [
                ("Conditional", world(false)),
                ("Empty", HashMap::new()),
                ("False", HashMap::new()),
                ("ImageCondition", HashMap::new()),
                ("OmittedContainer", world(false)),
                ("Strings", HashMap::new()),
                ("UnsetEssential", world(true)),
            ]
        );
        let mut spans: Vec<_> =
            diagnostics.iter().map(|d| (d.resource_logical_id().unwrap().to_string(), d.location.unwrap())).collect();
        spans.sort_by(|left, right| left.0.cmp(&right.0));
        if let Some(previous) = previous {
            assert_eq!(spans, previous);
        }
        previous = Some(spans);
    }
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
    let rego_findings = selected_findings(&rego, template, &["E3639", "F3003"]);
    let cel_findings = selected_findings(&cel, template, &["E3639", "F3003"]);
    assert_eq!(rego_findings, cel_findings);
    assert_eq!(rego_findings.len(), 4, "every reachable missing-throughput branch must be reported: {rego_findings:?}");
    assert!(
        rego_findings.iter().all(|finding| finding.starts_with("E3639|")),
        "the explicit semantic required owner must suppress generic F3003: {rego_findings:?}"
    );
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
Parameters:
  Image: {Type: String}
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
          Image: !Ref Image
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
fn nested_target_group_restrictions_fire_in_every_engine() {
    let template = include_str!("../../resources/templates/bad/E3681_E3683_E3684_target_group_restrictions.yaml");
    let findings = findings_from_all_engines(template, &["E3681", "E3683", "E3684"]);
    assert_eq!(findings[0], findings[1], "TargetGroup diagnostics must match between Rego and CEL");
    assert_eq!(findings[1], findings[2], "TargetGroup diagnostics must match in Composite");
    assert_eq!(findings[0].len(), 6, "each invalid TargetGroup branch must produce its owning rule: {:?}", findings[0]);
    for rule_id in ["E3681", "E3683", "E3684"] {
        assert_eq!(
            findings[0].iter().filter(|finding| finding.starts_with(rule_id)).count(),
            2,
            "expected two {rule_id} findings: {:?}",
            findings[0]
        );
    }
    for (rule_id, resource, path) in [
        ("E3681", "LambdaWithPort", "Properties.Port"),
        ("E3681", "IpTargetMissingVpcId", "Properties"),
        ("E3683", "GeneveWithWrongPort", "Properties.Port"),
        ("E3683", "TcpWithProtocolVersion", "Properties.ProtocolVersion"),
        ("E3684", "TcpHealthCheckWithMatcher", "Properties.Matcher"),
        ("E3684", "TcpHealthCheckWithProtocolVersion", "Properties.ProtocolVersion"),
    ] {
        assert!(
            findings[0]
                .iter()
                .any(|finding| finding.starts_with(rule_id) && finding.contains(&format!("|{resource}|{path}|"))),
            "missing {rule_id} finding for {resource} at {path}: {:?}",
            findings[0]
        );
    }
}

#[test]
fn valid_target_group_restrictions_stay_silent_in_every_engine() {
    let template = include_str!("../../resources/templates/good/E3681_E3683_E3684_target_group_restrictions.yaml");
    let findings = findings_from_all_engines(template, &["E3681", "E3683", "E3684"]);
    assert_eq!(findings[0], findings[1]);
    assert_eq!(findings[1], findings[2]);
    assert!(findings[0].is_empty(), "valid TargetGroup combinations must stay silent: {:?}", findings[0]);
}

#[test]
fn incomplete_icmp_minus_one_pair_fires_in_every_engine() {
    let template = include_str!("../../resources/templates/bad/E3688_minus_one_port_pairs.yaml");
    let findings = findings_from_all_engines(template, &["E3688"]);
    assert_eq!(findings[0], findings[1], "minus-one pair diagnostics must match between Rego and CEL");
    assert_eq!(findings[1], findings[2], "minus-one pair diagnostics must match in Composite");
    assert_eq!(findings[0].len(), 1, "only the incomplete ICMP type/code pair must be reported: {:?}", findings[0]);
    assert!(
        findings[0].iter().any(|finding| {
            finding.contains("|StandaloneIcmpIngress|Properties.ToPort|")
                && finding.contains("8 is not one of [-1, '-1']")
        }),
        "missing the incomplete ICMP pair finding: {:?}",
        findings[0]
    );
}

#[test]
fn complete_minus_one_port_pairs_stay_silent_in_every_engine() {
    let template = include_str!("../../resources/templates/good/sg_icmpv6_type_code.yaml");
    let findings = findings_from_all_engines(template, &["E3688"]);
    assert_eq!(findings[0], findings[1]);
    assert_eq!(findings[1], findings[2]);
    assert!(findings[0].is_empty(), "complete minus-one pairs must stay silent: {:?}", findings[0]);
}

#[test]
fn multiaz_cluster_storage_requirements_fire_in_every_engine() {
    let template = include_str!("../../resources/templates/bad/rds_dbclusterinstanceclass_invalid.yaml");
    let findings = findings_from_all_engines(template, &["E3692"]);
    assert_eq!(findings[0], findings[1], "Multi-AZ storage diagnostics must match between Rego and CEL");
    assert_eq!(findings[1], findings[2], "Multi-AZ storage diagnostics must match in Composite");
    assert_eq!(findings[0].len(), 2, "AllocatedStorage and Iops must both be required: {:?}", findings[0]);
    assert!(
        findings[0].iter().any(|finding| finding.contains("AllocatedStorage")),
        "missing AllocatedStorage finding: {:?}",
        findings[0]
    );
    assert!(findings[0].iter().any(|finding| finding.contains("Iops")), "missing Iops finding: {:?}", findings[0]);
}

#[test]
fn valid_multiaz_cluster_storage_stays_silent_in_every_engine() {
    let template = include_str!("../../resources/templates/good/E3692_multiaz_db_cluster_storage.yaml");
    let findings = findings_from_all_engines(template, &["E3692"]);
    assert_eq!(findings[0], findings[1]);
    assert_eq!(findings[1], findings[2]);
    assert!(findings[0].is_empty(), "complete Multi-AZ storage must stay silent: {:?}", findings[0]);
}

#[test]
fn multiaz_restore_still_enforces_explicit_restore_constraints() {
    let template = r#"
Resources:
  InvalidRestore:
    Type: AWS::RDS::DBCluster
    Properties:
      Engine: mysql
      SnapshotIdentifier: multi-az-cluster-snapshot
      BacktrackWindow: 1
      StorageType: io1
"#;
    let findings = findings_from_all_engines(template, &["E3692"]);
    assert_eq!(findings[0], findings[1], "restore diagnostics must match between Rego and CEL");
    assert_eq!(findings[1], findings[2], "restore diagnostics must match in Composite");
    assert_eq!(findings[0].len(), 2, "BacktrackWindow and missing Iops must both be reported: {:?}", findings[0]);
    assert!(
        findings[0].iter().any(|finding| finding.contains("BacktrackWindow")),
        "missing restore BacktrackWindow finding: {:?}",
        findings[0]
    );
    assert!(
        findings[0].iter().any(|finding| finding.contains("Iops")),
        "missing restore Iops finding: {:?}",
        findings[0]
    );
}

#[test]
fn conditional_multiaz_restore_checks_restore_and_fresh_worlds_independently() {
    let template = r#"
Parameters:
  SnapshotId:
    Type: String
    Default: ''
Conditions:
  HasSnapshot: !Not [!Equals [!Ref SnapshotId, '']]
Resources:
  Cluster:
    Type: AWS::RDS::DBCluster
    Properties:
      Engine: mysql
      DBClusterInstanceClass: !If [HasSnapshot, !Ref AWS::NoValue, db.m6gd.large]
      StorageType: gp3
      SnapshotIdentifier: !If [HasSnapshot, !Ref SnapshotId, !Ref AWS::NoValue]
      BacktrackWindow: !If [HasSnapshot, 1, !Ref AWS::NoValue]
"#;
    let rego = RegoEngine::new(EngineConfig::default()).unwrap();
    let cel = CelEngine::new(EngineConfig::default()).unwrap();
    let composite = CompositeEngine::new(CompositeEngineConfig::default()).unwrap();
    let engine_diagnostics = [
        ("rego", selected_diagnostics_with_config(&rego, template, &["E3692"], ValidateConfig::default())),
        ("cel", selected_diagnostics_with_config(&cel, template, &["E3692"], ValidateConfig::default())),
        ("composite", selected_diagnostics_with_config(&composite, template, &["E3692"], ValidateConfig::default())),
    ];
    let expected_identities: Vec<String> = engine_diagnostics[0].1.iter().map(diagnostic_identity).collect();
    for (engine, diagnostics) in &engine_diagnostics {
        assert_eq!(
            diagnostics.iter().map(diagnostic_identity).collect::<Vec<_>>(),
            expected_identities,
            "{engine} restore-world diagnostics differ"
        );
        assert_eq!(diagnostics.len(), 2, "{engine} must report one finding in each world: {diagnostics:?}");
        let fresh_create = diagnostics
            .iter()
            .find(|diagnostic| diagnostic.message.contains("AllocatedStorage"))
            .unwrap_or_else(|| panic!("{engine}: missing fresh-create finding: {diagnostics:?}"));
        assert_eq!(
            fresh_create.condition_scenario,
            Some(HashMap::from([("HasSnapshot".to_string(), false)])),
            "{engine}: AllocatedStorage applies only to fresh create"
        );
        let restore = diagnostics
            .iter()
            .find(|diagnostic| diagnostic.property_path.as_deref() == Some("Properties.BacktrackWindow"))
            .unwrap_or_else(|| panic!("{engine}: missing restore constraint finding: {diagnostics:?}"));
        assert_eq!(
            restore.condition_scenario,
            Some(HashMap::from([("HasSnapshot".to_string(), true)])),
            "{engine}: restore constraints must remain active"
        );
    }
}

#[test]
fn launch_template_vpc_mismatches_report_only_the_reachable_group_and_subnet_pairs() {
    let template = include_str!("../../resources/templates/bad/E3714_launch_template_vpc_identity.yaml");
    let (rego, cel) = engines();
    let composite = CompositeEngine::new(CompositeEngineConfig::default()).unwrap();
    let attached = HashMap::from([("UseOtherGroup".to_string(), true)]);
    for engine in [&rego as &dyn ValidationEngine, &cel, &composite] {
        let findings = selected_diagnostics_with_config(engine, template, &["E3714"], ValidateConfig::default());
        let mut locations: Vec<_> = findings
            .iter()
            .map(|finding| {
                (finding.resource_logical_id(), finding.property_path.as_deref(), finding.condition_scenario.as_ref())
            })
            .collect();
        locations.sort_by_key(|(group, _, _)| *group);
        assert_eq!(
            locations,
            [
                (Some("GroupB"), Some("Properties.VpcId"), Some(&attached)),
                (Some("LiteralGroup"), Some("Properties.VpcId"), None),
            ]
        );
    }
}

#[test]
fn same_or_unresolved_launch_template_vpc_identities_stay_silent() {
    let template = include_str!("../../resources/templates/good/E3714_launch_template_vpc_identity.yaml");
    let findings = findings_from_all_engines(template, &["E3714"]);
    assert_eq!(findings[0], findings[1]);
    assert_eq!(findings[1], findings[2]);
    assert!(
        findings[0].is_empty(),
        "same, mixed, parameter, and import VPC identities must stay conservative: {:?}",
        findings[0]
    );
}

#[test]
fn lambda_permission_matches_the_principal_to_the_referenced_resource() {
    let template = include_str!("../../resources/templates/bad/lambda_permission_principal.yaml");
    let findings = findings_from_all_engines(template, &["W3664"]);
    assert_eq!(findings[0], findings[1]);
    assert_eq!(findings[1], findings[2]);
    assert_eq!(findings[0].len(), 3, "{:?}", findings[0]);
    for resource in ["WrongBucketPrincipal", "WrongLogPrincipal"] {
        assert!(
            findings[0]
                .iter()
                .any(|finding| finding.starts_with(&format!("W3664|Warn|{resource}|Properties.Principal|"))),
            "missing {resource}: {:?}",
            findings[0]
        );
    }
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
fn conditional_lifecycle_rules_require_an_action_in_each_list_item() {
    let template = include_str!("../../resources/templates/bad/F3058_conditional_lifecycle_rule_actions.yaml");
    let (rego, cel) = engines();
    for engine in [&rego as &dyn ValidationEngine, &cel] {
        let findings = selected_diagnostics_with_config(engine, template, &["F3058"], ValidateConfig::default());
        assert_eq!(findings.len(), 2, "both rules can independently lose all their actions");
        for (index, condition) in [(0, "EnableLogExpiry"), (1, "EnableBackupExpiry")] {
            let path = format!("Properties.LifecycleConfiguration.Rules.{index}");
            let finding = findings.iter().find(|finding| finding.property_path.as_deref() == Some(&path));
            let expected = HashMap::from([("UseCustomRules".into(), true), (condition.into(), false)]);
            assert_eq!(finding.and_then(|finding| finding.condition_scenario.as_ref()), Some(&expected), "{path}");
        }
    }
}

#[test]
fn a_valid_lifecycle_rule_cannot_supply_an_action_for_its_sibling() {
    let template = include_str!("../../resources/templates/bad/F3058_conditional_lifecycle_rule_actions.yaml");
    let (rego, cel) = engines();
    for engine in [&rego as &dyn ValidationEngine, &cel] {
        for (rule_set, backup_expiry, expected_paths) in [
            ("custom", "enabled", vec![]),
            ("custom", "disabled", vec![Some("Properties.LifecycleConfiguration.Rules.1")]),
            ("default", "disabled", vec![]),
        ] {
            let config = ValidateConfig {
                parameter_overrides: HashMap::from([
                    ("RuleSet".into(), rule_set.into()),
                    ("ExpireLogs".into(), "enabled".into()),
                    ("ExpireBackups".into(), backup_expiry.into()),
                ]),
                ..Default::default()
            };
            let findings = selected_diagnostics_with_config(engine, template, &["F3058"], config);
            let paths: Vec<_> = findings.iter().map(|finding| finding.property_path.as_deref()).collect();
            assert_eq!(paths, expected_paths, "{rule_set} rule set, backup expiry {backup_expiry}");
        }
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
fn duplicate_s3_lifecycle_transition_storage_classes_are_reported_at_the_later_transition() {
    let template = include_str!("../../resources/templates/bad/E9021_E9023_s3_lifecycle_duplicates.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E9021"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E9021"]);
    assert_eq!(rego_findings, cel_findings, "duplicate storage class diagnostics must be identical across engines");

    let fix = "Keep only one transition per storage class in each lifecycle rule";
    let mut expected_findings: Vec<String> = [
        (0, "Transitions", 1),
        (0, "Transitions", 2),
        (1, "NoncurrentVersionTransitions", 1),
        (4, "Transitions", 1),
        (5, "Transitions", 1),
        (7, "Transitions", 1),
        (7, "Transitions", 1),
    ]
    .iter()
    .map(|(rule_index, transitions_property, transition_index)| {
        format!(
            "E9021|Error|Bucket|Properties.LifecycleConfiguration.Rules.{rule_index}.{transitions_property}.\
             {transition_index}.StorageClass|\
             StorageClass appears more than once in the {transitions_property} of lifecycle rule {rule_index}|{fix}"
        )
    })
    .collect();
    expected_findings.sort();
    assert_eq!(selected_findings(&rego, template, &["E9021"]), expected_findings);

    let mut expected_anchors = vec![
        "Bucket|Properties.LifecycleConfiguration.Rules.0.Transitions.1.StorageClass|17:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.0.Transitions.2.StorageClass|19:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.1.NoncurrentVersionTransitions.1.StorageClass|33:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.4.Transitions.1.StorageClass|51:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.5.Transitions.1.StorageClass|58:53",
        "Bucket|Properties.LifecycleConfiguration.Rules.7.Transitions.1.StorageClass|68:53",
        "Bucket|Properties.LifecycleConfiguration.Rules.7.Transitions.1.StorageClass|68:62",
    ];
    expected_anchors.sort();
    assert_eq!(selected_finding_anchors(&rego, template, &["E9021"]), expected_anchors);
    assert_eq!(selected_finding_anchors(&cel, template, &["E9021"]), expected_anchors);

    for engine in [&rego as &dyn ValidationEngine, &cel as &dyn ValidationEngine] {
        let mut conditional_values: Vec<bool> =
            selected_diagnostics_with_config(engine, template, &["E9021"], ValidateConfig::default())
                .iter()
                .filter_map(|diagnostic| {
                    diagnostic.condition_scenario.as_ref().and_then(|scenario| scenario.get("UseSharedValues")).copied()
                })
                .collect();
        conditional_values.sort_unstable();
        assert_eq!(conditional_values, vec![false, true, true]);
    }
}

#[test]
fn distinct_and_independent_s3_lifecycle_transition_storage_classes_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E9021_E9023_s3_lifecycle_duplicates.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E9021"]);
    let cel_findings = selected_findings(&cel, template, &["E9021"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "no storage class here is provably repeated: {rego_findings:?}");
}

#[test]
fn duplicate_s3_lifecycle_tag_filter_keys_are_reported_at_the_later_filter() {
    let template = include_str!("../../resources/templates/bad/E9021_E9023_s3_lifecycle_duplicates.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E9022"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E9022"]);
    assert_eq!(rego_findings, cel_findings, "duplicate tag filter key diagnostics must be identical across engines");

    let fix = "Use each tag key at most once per lifecycle rule";
    let mut expected_findings: Vec<String> = [(0, 2), (3, 1)]
        .iter()
        .map(|(rule_index, filter_index)| {
            format!(
                "E9022|Error|Bucket|Properties.LifecycleConfiguration.Rules.{rule_index}.TagFilters.{filter_index}.Key|\
                 Tag filter key appears more than once in lifecycle rule {rule_index}|{fix}"
            )
        })
        .collect();
    expected_findings.sort();
    assert_eq!(selected_findings(&rego, template, &["E9022"]), expected_findings);

    let mut expected_anchors = vec![
        "Bucket|Properties.LifecycleConfiguration.Rules.0.TagFilters.2.Key|26:17",
        "Bucket|Properties.LifecycleConfiguration.Rules.3.TagFilters.1.Key|44:17",
    ];
    expected_anchors.sort();
    assert_eq!(selected_finding_anchors(&rego, template, &["E9022"]), expected_anchors);
    assert_eq!(selected_finding_anchors(&cel, template, &["E9022"]), expected_anchors);
}

#[test]
fn distinct_and_independent_s3_lifecycle_tag_filter_keys_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E9021_E9023_s3_lifecycle_duplicates.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E9022"]);
    let cel_findings = selected_findings(&cel, template, &["E9022"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "no tag filter key here is provably repeated: {rego_findings:?}");
}

#[test]
fn duplicate_s3_lifecycle_rule_ids_are_reported_once_per_later_rule_scenario() {
    let template = include_str!("../../resources/templates/bad/E9021_E9023_s3_lifecycle_duplicates.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E9023"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E9023"]);
    assert_eq!(rego_findings, cel_findings, "duplicate rule id diagnostics must be identical across engines");

    let fix = "Give every lifecycle rule its own Id";
    let mut expected_findings: Vec<String> = [
        ("Bucket", 1),
        ("Bucket", 2),
        ("Bucket", 4),
        ("Bucket", 6),
        ("Bucket", 8),
        ("Bucket", 8),
        ("DirectoryBucket", 1),
    ]
    .iter()
    .map(|(resource_id, later_index)| {
        format!(
            "E9023|Error|{resource_id}|Properties.LifecycleConfiguration.Rules.{later_index}.Id|\
             Lifecycle rule Id appears more than once in this lifecycle configuration|{fix}"
        )
    })
    .collect();
    expected_findings.sort();
    assert_eq!(selected_findings(&rego, template, &["E9023"]), expected_findings);

    let mut expected_anchors = vec![
        "Bucket|Properties.LifecycleConfiguration.Rules.1.Id|28:13",
        "Bucket|Properties.LifecycleConfiguration.Rules.2.Id|35:13",
        "Bucket|Properties.LifecycleConfiguration.Rules.4.Id|46:13",
        "Bucket|Properties.LifecycleConfiguration.Rules.6.Id|60:39",
        "Bucket|Properties.LifecycleConfiguration.Rules.8.Id|70:39",
        "Bucket|Properties.LifecycleConfiguration.Rules.8.Id|70:54",
        "DirectoryBucket|Properties.LifecycleConfiguration.Rules.1.Id|83:13",
    ];
    expected_anchors.sort();
    assert_eq!(selected_finding_anchors(&rego, template, &["E9023"]), expected_anchors);
    assert_eq!(selected_finding_anchors(&cel, template, &["E9023"]), expected_anchors);

    for engine in [&rego as &dyn ValidationEngine, &cel as &dyn ValidationEngine] {
        let mut conditional_values: Vec<bool> =
            selected_diagnostics_with_config(engine, template, &["E9023"], ValidateConfig::default())
                .iter()
                .filter_map(|diagnostic| {
                    diagnostic.condition_scenario.as_ref().and_then(|scenario| scenario.get("UseSharedValues")).copied()
                })
                .collect();
        conditional_values.sort_unstable();
        assert_eq!(conditional_values, vec![false, true, true]);
    }
}

#[test]
fn unique_and_independent_s3_lifecycle_rule_ids_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E9021_E9023_s3_lifecycle_duplicates.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E9023"]);
    let cel_findings = selected_findings(&cel, template, &["E9023"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "no rule id here is provably repeated: {rego_findings:?}");
}

#[test]
fn s3_lifecycle_duplicate_identity_distinguishes_dynamic_and_fixed_values() {
    let template = r#"
Parameters:
  SingletonClass:
    Type: String
    AllowedValues: [GLACIER]
  SingletonId:
    Type: String
    AllowedValues: [shared]
  SingletonKey:
    Type: String
    AllowedValues: [env]
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      LifecycleConfiguration:
        Rules:
          - Id: shared
            Status: Enabled
            Transitions:
              - StorageClass: GLACIER
                TransitionInDays: 90
              - StorageClass: !Sub "${SingletonClass}"
                TransitionInDays: 180
            TagFilters:
              - Key: env
                Value: dev
              - Key: !Sub "${SingletonKey}"
                Value: prod
          - Id: !Sub "${SingletonId}"
            Status: Enabled
            ExpirationInDays: 30
          - Id: us-east-1
            Status: Enabled
            ExpirationInDays: 60
            TagFilters:
              - Key: us-east-1
                Value: dev
              - Key: !Sub "${AWS::Region}"
                Value: prod
          - Id: !Sub "${AWS::Region}"
            Status: Enabled
            ExpirationInDays: 90
          - Id: aws
            Status: Enabled
            ExpirationInDays: 120
          - Id: !Sub "${AWS::Partition}"
            Status: Enabled
            ExpirationInDays: 150
"#;
    let (rego, cel) = engines();
    let rule_ids = ["E9021", "E9022", "E9023"];
    let rego_default = selected_findings(&rego, template, &rule_ids);
    let cel_default = selected_findings(&cel, template, &rule_ids);
    assert_eq!(rego_default, cel_default);
    assert_eq!(rego_default.iter().filter(|finding| finding.starts_with("E9021|")).count(), 1);
    assert_eq!(rego_default.iter().filter(|finding| finding.starts_with("E9022|")).count(), 1);
    assert_eq!(rego_default.iter().filter(|finding| finding.starts_with("E9023|")).count(), 1);

    let config = ValidateConfig {
        pseudo_parameter_overrides: PseudoParameterOverrides {
            region: Some("us-east-1".to_string()),
            ..Default::default()
        },
        ..Default::default()
    };
    let rego_fixed = selected_findings_with_config(&rego, template, &rule_ids, config.clone());
    let cel_fixed = selected_findings_with_config(&cel, template, &rule_ids, config);
    assert_eq!(rego_fixed, cel_fixed);
    assert_eq!(rego_fixed.iter().filter(|finding| finding.starts_with("E9021|")).count(), 1);
    assert_eq!(rego_fixed.iter().filter(|finding| finding.starts_with("E9022|")).count(), 2);
    assert_eq!(rego_fixed.iter().filter(|finding| finding.starts_with("E9023|")).count(), 3);
}

#[test]
fn mutually_exclusive_s3_lifecycle_rule_ids_are_not_reported() {
    let template = r#"
Conditions:
  UseFirst: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      LifecycleConfiguration:
        Rules:
          - !If
            - UseFirst
            - Id: shared
              Status: Enabled
              ExpirationInDays: 30
            - !Ref AWS::NoValue
          - !If
            - UseFirst
            - !Ref AWS::NoValue
            - Id: shared
              Status: Enabled
              ExpirationInDays: 60
"#;
    let (rego, cel) = engines();
    assert!(selected_findings(&rego, template, &["E9023"]).is_empty());
    assert!(selected_findings(&cel, template, &["E9023"]).is_empty());
}

#[test]
fn duplicate_s3_lifecycle_rule_id_witness_precedence_matches_across_engines() {
    let template = r#"
Parameters:
  First:
    Type: String
  Second:
    Type: String
Conditions:
  UseFirst: !Equals [!Ref First, "yes"]
  UseSecond: !Equals [!Ref Second, "yes"]
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      LifecycleConfiguration:
        Rules:
          - Id: !If [UseFirst, shared, first-only]
            Status: Enabled
            ExpirationInDays: 30
          - Id: shared
            Status: Enabled
            ExpirationInDays: 60
          - Id: !If [UseSecond, shared, second-only]
            Status: Enabled
            ExpirationInDays: 90
"#;
    let (rego, cel) = engines();
    let scenarios = |engine: &dyn ValidationEngine| {
        let mut scenarios: Vec<Vec<(String, bool)>> =
            selected_diagnostics_with_config(engine, template, &["E9023"], ValidateConfig::default())
                .into_iter()
                .map(|diagnostic| {
                    let mut scenario: Vec<(String, bool)> =
                        diagnostic.condition_scenario.unwrap_or_default().into_iter().collect();
                    scenario.sort_unstable();
                    scenario
                })
                .collect();
        scenarios.sort();
        scenarios
    };
    let expected = vec![vec![("UseFirst".to_string(), true)], vec![("UseSecond".to_string(), true)]];
    assert_eq!(scenarios(&rego), expected);
    assert_eq!(scenarios(&cel), expected);
}

#[test]
fn duplicate_s3_lifecycle_rule_id_keeps_resource_condition_witness() {
    let template = r#"
Conditions:
  CreateBucket: !Equals [!Ref AWS::Region, us-east-1]
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Condition: CreateBucket
    Properties:
      LifecycleConfiguration:
        Rules:
          - Id: shared
            Status: Enabled
            ExpirationInDays: 30
          - Id: shared
            Status: Enabled
            ExpirationInDays: 60
"#;
    let (rego, cel) = engines();
    for engine in [&rego as &dyn ValidationEngine, &cel as &dyn ValidationEngine] {
        let diagnostics = selected_diagnostics_with_config(engine, template, &["E9023"], ValidateConfig::default());
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].condition_scenario, Some(HashMap::from([("CreateBucket".to_string(), true)])));
    }
}

#[test]
fn duplicate_s3_lifecycle_subset_witnesses_bypass_pair_budget() {
    let mut template = String::from("Parameters:\n  Selector:\n    Type: String\n    AllowedValues:\n      - create\n");
    for index in 0..24 {
        template.push_str(&format!("      - value-{index}\n"));
    }
    template.push_str("Conditions:\n  CreateBucket: !Not [!Equals [!Ref Selector, never]]\n");
    for index in 0..24 {
        template.push_str(&format!("  C{index}: !Equals [!Ref Selector, value-{index}]\n"));
    }
    template.push_str(
        "Resources:\n  Bucket:\n    Type: AWS::S3::Bucket\n    Condition: CreateBucket\n    Properties:\n      LifecycleConfiguration:\n        Rules:\n          - Id: shared\n            Status: Enabled\n            ExpirationInDays: 30\n",
    );
    for index in 0..24 {
        template.push_str(&format!(
            "          - Id: !If [C{index}, shared, unique-{index}]\n            Status: Enabled\n            ExpirationInDays: 60\n"
        ));
    }

    let validator = SchemaValidator::default();
    let (rego, cel) = engines();
    for engine in [&rego as &dyn ValidationEngine, &cel as &dyn ValidationEngine] {
        let report = validate_bytes(engine, &validator, template.as_bytes(), ValidateConfig::default()).unwrap();
        assert_eq!(report.diagnostics.iter().filter(|diagnostic| diagnostic.rule_id == "E9023").count(), 24);
        assert!(!report.diagnostics.iter().any(|diagnostic| diagnostic.rule_id == "W9052"));
    }
}

#[test]
fn duplicate_s3_lifecycle_reverse_subset_witness_bypasses_pair_budget() {
    let mut template = String::from("Parameters:\n  Selector:\n    Type: String\n    AllowedValues:\n      - create\n");
    for index in 0..24 {
        template.push_str(&format!("      - value-{index}\n"));
    }
    template.push_str("Conditions:\n  CreateBucket: !Not [!Equals [!Ref Selector, never]]\n");
    for index in 0..24 {
        template.push_str(&format!("  C{index}: !Equals [!Ref Selector, value-{index}]\n"));
    }
    template.push_str(
        "Resources:\n  Bucket:\n    Type: AWS::S3::Bucket\n    Condition: CreateBucket\n    Properties:\n      LifecycleConfiguration:\n        Rules:\n",
    );
    for index in 0..24 {
        template.push_str(&format!(
            "          - Id: !If [C{index}, shared, unique-{index}]\n            Status: Enabled\n            ExpirationInDays: 30\n"
        ));
    }
    template.push_str("          - Id: shared\n            Status: Enabled\n            ExpirationInDays: 60\n");

    let validator = SchemaValidator::default();
    let (rego, cel) = engines();
    let diagnostics = |engine: &dyn ValidationEngine| {
        validate_bytes(engine, &validator, template.as_bytes(), ValidateConfig::default())
            .unwrap()
            .diagnostics
            .into_iter()
            .filter(|diagnostic| {
                diagnostic.rule_id == "E9023"
                    && diagnostic.property_path.as_deref() == Some("Properties.LifecycleConfiguration.Rules.24.Id")
            })
            .collect::<Vec<_>>()
    };
    let rego_diagnostics = diagnostics(&rego);
    let cel_diagnostics = diagnostics(&cel);
    assert_eq!(rego_diagnostics.len(), 1);
    assert_eq!(cel_diagnostics.len(), 1);
    assert_eq!(rego_diagnostics[0].condition_scenario, cel_diagnostics[0].condition_scenario);
    assert_eq!(
        rego_diagnostics[0].condition_scenario,
        Some(HashMap::from([("C0".to_string(), true), ("CreateBucket".to_string(), true),]))
    );
}

#[test]
fn duplicate_s3_lifecycle_cross_condition_work_is_bounded_and_suppressible() {
    let mut template = String::from("Parameters:\n  Selector:\n    Type: String\n    AllowedValues:\n");
    for index in 0..24 {
        template.push_str(&format!("      - value-{index}\n"));
    }
    template.push_str("Conditions:\n");
    for index in 0..24 {
        template.push_str(&format!("  C{index}: !Equals [!Ref Selector, value-{index}]\n"));
    }
    template.push_str(
        "Resources:\n  Bucket:\n    Type: AWS::S3::Bucket\n    Properties:\n      LifecycleConfiguration:\n        Rules:\n",
    );
    for index in 0..24 {
        template.push_str(&format!(
            "          - Id: !If [C{index}, shared, unique-{index}]\n            Status: Enabled\n            ExpirationInDays: 30\n"
        ));
    }

    let validator = SchemaValidator::default();
    let (rego, cel) = engines();
    for engine in [&rego as &dyn ValidationEngine, &cel as &dyn ValidationEngine] {
        let report = validate_bytes(engine, &validator, template.as_bytes(), ValidateConfig::default()).unwrap();
        assert!(report.diagnostics.iter().any(|diagnostic| diagnostic.rule_id == "W9052"));
        assert!(!report.diagnostics.iter().any(|diagnostic| diagnostic.rule_id == "E9023"));

        let config = ValidateConfig {
            filters: FilterConfig::new(
                RuleFilterConfig::default(),
                RuleFilterConfig { ids: vec!["E9023".to_string()], ..Default::default() },
            ),
            ..Default::default()
        };
        let report = validate_bytes(engine, &validator, template.as_bytes(), config).unwrap();
        assert!(!report.diagnostics.iter().any(|diagnostic| diagnostic.rule_id == "W9052"));
    }
}

#[test]
fn duplicate_s3_lifecycle_rule_id_output_is_linear_in_rule_count() {
    let mut template = String::from(
        "Resources:\n  Bucket:\n    Type: AWS::S3::Bucket\n    Properties:\n      LifecycleConfiguration:\n        Rules:\n",
    );
    for _ in 0..1_000 {
        template.push_str("          - Id: duplicate\n            Status: Enabled\n            ExpirationInDays: 30\n");
    }

    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, &template, &["E9023"]);
    let cel_findings = selected_findings(&cel, &template, &["E9023"]);
    assert_eq!(rego_findings, cel_findings, "the engines must bound duplicate-id output identically");
    assert_eq!(rego_findings.len(), 999, "each later rule needs exactly one finding");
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
                && finding.contains("4000 exceeds maximum 3600 for a TOKEN or REQUEST authorizer")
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
fn conditional_value_constraints_respect_limits_and_keep_cluster_members_clean() {
    let template = include_str!("../../resources/templates/good/conditional_constraints_within_limits.yaml");
    let (rego, cel) = engines();
    let rule_ids = ["E3717", "E3718", "E3719", "E3723", "E3031"];
    let rego_findings = selected_findings(&rego, template, &rule_ids);
    let cel_findings = selected_findings(&cel, template, &rule_ids);
    assert_eq!(rego_findings, cel_findings);
    assert!(
        rego_findings.is_empty(),
        "values within their limits and Aurora cluster members without instance-owned retention must stay clean: {rego_findings:?}"
    );
}

#[test]
fn unmanaged_batch_compute_environments_require_nonempty_service_roles() {
    let template = include_str!("../../resources/templates/bad/F3003_F3033_batch_unmanaged_service_role.yaml");
    let (rego, cel) = engines();
    let rule_ids = ["F3003", "F3033"];
    let rego_findings = selected_findings(&rego, template, &rule_ids);
    let cel_findings = selected_findings(&cel, template, &rule_ids);

    assert_eq!(rego_findings, cel_findings, "Batch service-role diagnostics must be identical");
    assert_eq!(
        rego_findings.len(),
        3,
        "static and conditional missing roles plus one empty role must be reported: {rego_findings:?}"
    );
    assert!(
        rego_findings.iter().any(|finding| {
            finding.starts_with("F3003|")
                && finding.contains("|MissingServiceRole|Properties|")
                && finding.contains("'ServiceRole' is a required property for an unmanaged compute environment")
        }),
        "{rego_findings:?}"
    );
    assert!(
        rego_findings.iter().any(|finding| {
            finding.starts_with("F3003|")
                && finding.contains("|ManagedBranchOnlyRole|Properties|")
                && finding.contains("'ServiceRole' is a required property for an unmanaged compute environment")
        }),
        "{rego_findings:?}"
    );
    assert!(
        rego_findings.iter().any(|finding| {
            finding.starts_with("F3033|")
                && finding.contains("|EmptyServiceRole|Properties.ServiceRole|")
                && finding.contains("String length 0 is below minimum 1 for an unmanaged compute environment")
        }),
        "{rego_findings:?}"
    );
}

#[test]
fn managed_batch_compute_environments_may_omit_the_service_role() {
    let template = include_str!("../../resources/templates/good/enum_case_insensitive_casing.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["F3003", "F3033"]);
    let cel_findings = selected_findings(&cel, template, &["F3003", "F3033"]);

    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "managed compute environments may use the default service-linked role");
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

    let mut expected_scenario = HashMap::from([("OuterEnabled".to_string(), true)]);
    // The final eight members put AWS::NoValue in the true branch.
    for index in 0..17 {
        expected_scenario.insert(format!("Enabled{index:02}"), index < 9);
    }
    for (engine_name, engine) in [("rego", &rego as &dyn ValidationEngine), ("cel", &cel as &dyn ValidationEngine)] {
        let diagnostics = selected_diagnostics_with_config(engine, template, &["F3032"], ValidateConfig::default());
        assert_eq!(diagnostics.len(), 1, "{engine_name}: expected one cardinality finding");
        assert_eq!(diagnostics[0].condition_scenario.as_ref(), Some(&expected_scenario));
    }
}

#[test]
fn aurora_cluster_member_constraints_report_the_offending_properties() {
    let invalid = include_str!("../../resources/templates/bad/aurora_cluster_member_properties.yaml");
    let valid = include_str!("../../resources/templates/good/aurora_cluster_member_properties.yaml");
    let rules = ["E3682", "E3709", "E3719"];
    let findings = findings_from_all_engines(invalid, &rules);
    assert_eq!(findings[0], findings[1]);
    assert_eq!(findings[0], findings[2]);
    assert_eq!(findings[0].len(), 3);
    for (rule, resource, path) in [
        ("E3682", "MixedCaseMember", "Properties"),
        ("E3709", "Member", "Properties.StorageEncrypted"),
        ("E3719", "Member", "Properties.BackupRetentionPeriod"),
    ] {
        assert!(
            findings[0]
                .iter()
                .any(|finding| finding.starts_with(rule) && finding.contains(&format!("|{resource}|{path}|"))),
            "expected {rule} at {resource}.{path}: {:?}",
            findings[0]
        );
    }
    for findings in findings_from_all_engines(valid, &rules) {
        assert!(findings.is_empty(), "valid Aurora member properties: {findings:?}");
    }
}

#[test]
fn cluster_member_retention_is_forbidden_even_when_the_value_is_unresolved() {
    let template = r#"
Parameters:
  Days: {Type: Number}
  Mode: {Type: String}
  Deployment: {Type: String}
Conditions:
  SetRetention: !Equals [!Ref Mode, set]
  UseCluster: !Equals [!Ref Deployment, cluster]
Resources:
  Member:
    Type: AWS::RDS::DBInstance
    Properties:
      DBInstanceClass: db.r6g.large
      Engine: aurora-mysql
      DBClusterIdentifier: !If [UseCluster, example, !Ref 'AWS::NoValue']
      BackupRetentionPeriod: !If [SetRetention, !Ref Days, !Ref 'AWS::NoValue']
  SeparateBranches:
    Type: AWS::RDS::DBInstance
    Properties: !If
      - UseCluster
      - {Engine: aurora-mysql, DBClusterIdentifier: example, DBInstanceClass: db.r6g.large}
      - {Engine: mysql, BackupRetentionPeriod: 7, DBInstanceClass: db.r6g.large}
"#;
    let (rego, cel) = engines();
    for engine in [&rego as &dyn ValidationEngine, &cel as &dyn ValidationEngine] {
        let findings = selected_diagnostics_with_config(engine, template, &["E3719"], ValidateConfig::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].resource_logical_id(), Some("Member"));
        assert_eq!(findings[0].property_path.as_deref(), Some("Properties.BackupRetentionPeriod"));
        assert_eq!(
            findings[0].condition_scenario,
            Some(HashMap::from([("SetRetention".to_string(), true), ("UseCluster".to_string(), true)]))
        );
        assert!(findings[0].message.contains("on the DB cluster"));
    }
}

#[test]
fn whole_properties_negated_constraints_are_enforced() {
    let bad = include_str!("../../resources/templates/bad/F3002_whole_properties_negated_constraints.yaml");
    let good = include_str!("../../resources/templates/good/F3002_whole_properties_negated_constraints.yaml");
    let (rego, cel) = engines();

    let rego_bad = selected_findings_with_spans(&rego, bad, &["F3002"]);
    let cel_bad = selected_findings_with_spans(&cel, bad, &["F3002"]);
    assert_eq!(rego_bad, cel_bad, "whole-Properties schema diagnostics must match, spans included");
    assert_eq!(rego_bad.len(), 3, "each invalid resource must violate its root negated constraint: {rego_bad:?}");
    for resource in ["InvalidFlowLog", "InvalidPlacementGroup", "InvalidTargetGroup"] {
        assert!(rego_bad.iter().any(|finding| finding.contains(&format!("|{resource}|Properties|"))));
    }

    assert!(selected_findings_with_spans(&rego, good, &["F3002"]).is_empty());
    assert!(selected_findings_with_spans(&cel, good, &["F3002"]).is_empty());
}

#[test]
fn alias_ttl_rule_reports_the_standalone_and_grouped_record() {
    let template = include_str!("../../resources/templates/bad/route53.yaml");
    let (rego, cel) = engines();
    for engine in [&rego as &dyn ValidationEngine, &cel] {
        let findings = selected_diagnostics_with_config(engine, template, &["E3029"], ValidateConfig::default());
        let mut paths: Vec<_> =
            findings.iter().map(|d| (d.resource_logical_id(), d.property_path.as_deref())).collect();
        paths.sort_unstable();
        assert_eq!(
            paths,
            [
                (Some("MyAliasRecordSet"), Some("Properties.TTL")),
                (Some("MyRecordSetGroup"), Some("Properties.RecordSets.8.TTL"))
            ]
        );
    }
}

#[test]
fn route53_alias_checks_ignore_unrelated_property_scenarios() {
    let template = include_str!("../../resources/templates/bad/E3029_alias_projection_covering.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E3029", "I9002", "W9052"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E3029", "I9002", "W9052"]);

    assert_eq!(rego_findings, cel_findings, "Route53 alias diagnostics must be identical, spans included");
    assert_eq!(rego_findings.len(), 3, "expected both standalone findings and the grouped TTL: {rego_findings:?}");
    assert!(rego_findings.iter().all(|finding| finding.starts_with("E3029|")), "{rego_findings:?}");
    assert!(rego_findings.iter().any(|finding| finding.contains("|Group|Properties.RecordSets.0.TTL|")));
    assert!(rego_findings.iter().any(|finding| finding.contains("|Properties.TTL|")));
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
    let rego_findings = selected_findings_with_spans(&rego, template, &["E3023", "F3032"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E3023", "F3032"]);

    assert_eq!(rego_findings, cel_findings, "conditional CNAME count diagnostics must match, spans included");
    assert!(
        rego_findings.iter().all(|finding| finding.starts_with("E3023|")),
        "E3023 must be the sole owner of CNAME cardinality: {rego_findings:?}"
    );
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
fn route53_record_hostnames_and_soa_cardinality_match_the_extension_contract() {
    let invalid = include_str!("../../resources/templates/bad/route53.yaml");
    let valid = include_str!("../../resources/templates/good/route53_conditional_record_items.yaml");

    let invalid_findings = findings_from_all_engines(invalid, &["E3023"]);
    assert_eq!(invalid_findings[0], invalid_findings[1], "Rego and CEL must emit identical Route53 findings");
    assert_eq!(invalid_findings[1], invalid_findings[2], "Composite must retain the same Route53 findings");
    for findings in &invalid_findings {
        for (resource, path) in [
            ("MyUnicodeCNAMERecordSet", "Properties.ResourceRecords.0"),
            ("MyNSRecordSet", "Properties.ResourceRecords.0"),
            ("MyPTRRecordSet", "Properties.ResourceRecords.0"),
            ("MyUnicodeMXRecordSet", "Properties.ResourceRecords.0"),
            ("MySOARecordSet", "Properties.ResourceRecords"),
            ("MyRecordSetGroup", "Properties.RecordSets.9.ResourceRecords.0"),
            ("MyRecordSetGroup", "Properties.RecordSets.10.ResourceRecords.0"),
            ("MyRecordSetGroup", "Properties.RecordSets.11.ResourceRecords.0"),
            ("MyRecordSetGroup", "Properties.RecordSets.12.ResourceRecords.0"),
            ("MyRecordSetGroup", "Properties.RecordSets.13.ResourceRecords"),
        ] {
            assert!(
                findings.iter().any(|finding| finding.contains(&format!("|{resource}|{path}|"))),
                "missing E3023 at {resource}.{path}: {findings:?}"
            );
        }
    }

    let valid_findings = findings_from_all_engines(valid, &["E3023"]);
    assert_eq!(valid_findings[0], valid_findings[1]);
    assert_eq!(valid_findings[1], valid_findings[2]);
    for findings in &valid_findings {
        assert!(findings.is_empty(), "valid Route53 record values must remain accepted: {findings:?}");
    }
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
    let template = include_str!("../../resources/templates/bad/F3032_whole_properties_item_cardinality.yaml");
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
fn fargate_log_driver_validation_ignores_unrelated_container_conditions() {
    let template = include_str!("../../resources/templates/bad/W9052_scenario_product_covering.yaml");
    let validator = SchemaValidator::default();
    let (rego, cel) = engines();
    for engine in [&rego as &dyn ValidationEngine, &cel] {
        let report = validate_bytes(engine, &validator, template.as_bytes(), ValidateConfig::default()).unwrap();
        assert_eq!(report.status, ReportStatus::Ok);
        assert!(report.metadata.budget_exhaustions.is_none());
        let finding = report.diagnostics.iter().find(|finding| finding.rule_id == "E3048").unwrap();
        assert_eq!(
            finding.property_path.as_deref(),
            Some("Properties.ContainerDefinitions.0.LogConfiguration.LogDriver")
        );
        assert!(finding.message.contains("syslog"));
    }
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

#[test]
fn deployable_omni_dashboard_bodies_are_reported_identically() {
    let template = include_str!("../../resources/templates/bad/E9024_omni_dashboard_body_shape.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E9024"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E9024"]);
    assert_eq!(rego_findings, cel_findings, "E9024 diagnostics must be identical across engines");

    let invalid_json = "Body is not valid JSON";
    let shape = "Body must be a JSON object whose only top-level member is a 'panels' array";
    let fix = "Set Body to a JSON object with a single top-level 'panels' array, such as {\"panels\": []}";
    let expected_findings: Vec<String> = [
        ("BlockScalarDashboard", invalid_json),
        ("ConditionalBodyDashboard", shape),
        ("ConditionalPropertiesDashboard", shape),
        ("ConditionalResourceDashboard", shape),
        ("ExtraMemberDashboard", shape),
        ("JoinDashboard", shape),
        ("MalformedJsonDashboard", invalid_json),
        ("PanelsObjectDashboard", shape),
        ("SelectDashboard", shape),
        ("SubDashboard", shape),
        ("TopLevelArrayDashboard", shape),
        ("UnclosedDeepDashboard", invalid_json),
        ("WidgetsOnlyDashboard", shape),
    ]
    .iter()
    .map(|(resource, message)| format!("E9024|Error|{resource}|Properties.Body|{message}|{fix}"))
    .collect();
    assert_eq!(selected_findings(&rego, template, &["E9024"]), expected_findings);

    let expected_anchors = [
        "BlockScalarDashboard|Properties.Body|53:7",
        "ConditionalBodyDashboard|Properties.Body|88:26",
        "ConditionalPropertiesDashboard|Properties.Body|98:9",
        "ConditionalResourceDashboard|Properties.Body|105:7",
        "ExtraMemberDashboard|Properties.Body|35:7",
        "JoinDashboard|Properties.Body|68:7",
        "MalformedJsonDashboard|Properties.Body|23:7",
        "PanelsObjectDashboard|Properties.Body|47:7",
        "SelectDashboard|Properties.Body|82:7",
        "SubDashboard|Properties.Body|74:7",
        "TopLevelArrayDashboard|Properties.Body|41:7",
        "UnclosedDeepDashboard|Properties.Body|62:7",
        "WidgetsOnlyDashboard|Properties.Body|29:7",
    ];
    assert_eq!(selected_finding_anchors(&rego, template, &["E9024"]), expected_anchors);
    assert_eq!(selected_finding_anchors(&cel, template, &["E9024"]), expected_anchors);

    let expected_scenarios: Vec<(String, bool)> = [
        ("ConditionalBodyDashboard", true),
        ("ConditionalPropertiesDashboard", false),
        ("ConditionalResourceDashboard", true),
    ]
    .iter()
    .map(|(resource, is_prod)| (resource.to_string(), *is_prod))
    .collect();
    for engine in [&rego as &dyn ValidationEngine, &cel] {
        assert_eq!(omni_dashboard_is_prod_scenarios(engine, template), expected_scenarios);
    }
}

/// Each conditional E9024 finding as `(resource, IsProd)`, sorted; every other
/// finding must carry no condition scenario.
fn omni_dashboard_is_prod_scenarios(engine: &dyn ValidationEngine, template: &str) -> Vec<(String, bool)> {
    let diagnostics = selected_diagnostics_with_config(engine, template, &["E9024"], ValidateConfig::default());
    let mut scenarios: Vec<(String, bool)> = diagnostics
        .iter()
        .filter_map(|diagnostic| {
            let scenario = diagnostic.condition_scenario.as_ref()?;
            assert_eq!(scenario.len(), 1, "only IsProd decides a deployment here: {scenario:?}");
            let is_prod = *scenario.get("IsProd").expect("the scenario must name IsProd");
            Some((diagnostic.resource_logical_id().unwrap_or("").to_string(), is_prod))
        })
        .collect();
    scenarios.sort();
    scenarios
}

#[test]
fn omni_dashboard_body_under_never_true_resource_condition_is_not_reported() {
    let template = r#"
Conditions:
  NeverCreate: !Equals [one, two]
Resources:
  Dashboard:
    Type: AWS::CloudWatch::OmniDashboard
    Condition: NeverCreate
    Properties:
      SpaceId: a1b2c3d4-5e6f-4a3b-8c9d-0e1f2a3b4c5d
      Name: never-created
      Body: '{"widgets": []}'
"#;
    let (rego, cel) = engines();
    assert!(selected_findings(&rego, template, &["E9024"]).is_empty());
    assert!(selected_findings(&cel, template, &["E9024"]).is_empty());
}

#[test]
fn omni_dashboard_body_nesting_depth_does_not_make_valid_json_invalid() {
    let dashboard = |name: &str, body: &str| {
        format!(
            "  {name}:\n    Type: AWS::CloudWatch::OmniDashboard\n    Properties:\n      SpaceId: \
             a1b2c3d4-5e6f-4a3b-8c9d-0e1f2a3b4c5d\n      Name: {name}\n      Body: '{body}'\n"
        )
    };
    let nested = |depth: usize, closed: usize| format!(r#"{{"panels": {}{}}}"#, "[".repeat(depth), "]".repeat(closed));
    let mut template = String::from("Resources:\n");
    for depth in [125, 126, 127, 128, 129, 10_000] {
        template.push_str(&dashboard(&format!("Valid{depth}"), &nested(depth, depth)));
        template.push_str(&dashboard(&format!("Unclosed{depth}"), &nested(depth, depth - 1)));
    }
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, &template, &["E9024"]);
    assert_eq!(rego_findings, selected_findings(&cel, &template, &["E9024"]));
    let fix = "Set Body to a JSON object with a single top-level 'panels' array, such as {\"panels\": []}";
    let expected: Vec<String> = [10_000, 125, 126, 127, 128, 129]
        .iter()
        .map(|depth| format!("E9024|Error|Unclosed{depth}|Properties.Body|Body is not valid JSON|{fix}"))
        .collect();
    assert_eq!(rego_findings, expected);
}

#[test]
fn valid_omni_dashboard_bodies_are_not_reported() {
    let template = include_str!("../../resources/templates/good/E9024_omni_dashboard_body_shape.yaml");
    let (rego, cel) = engines();
    let rego_findings = selected_findings(&rego, template, &["E9024"]);
    let cel_findings = selected_findings(&cel, template, &["E9024"]);
    assert_eq!(rego_findings, cel_findings);
    assert!(rego_findings.is_empty(), "every body here is a panels document or deploy-time: {rego_findings:?}");
}

#[test]
fn omni_dashboard_body_json_edge_cases_are_judged_identically() {
    let template = r#"
Resources:
  DuplicatePanels:
    Type: AWS::CloudWatch::OmniDashboard
    Properties:
      SpaceId: a1b2c3d4-5e6f-4a3b-8c9d-0e1f2a3b4c5d
      Name: duplicate-panels
      Body: '{"panels": [], "panels": {}}'
  HugeNumber:
    Type: AWS::CloudWatch::OmniDashboard
    Properties:
      SpaceId: a1b2c3d4-5e6f-4a3b-8c9d-0e1f2a3b4c5d
      Name: huge-number
      Body: '{"panels": [1e400]}'
  HugeNumberWidgets:
    Type: AWS::CloudWatch::OmniDashboard
    Properties:
      SpaceId: a1b2c3d4-5e6f-4a3b-8c9d-0e1f2a3b4c5d
      Name: huge-number-widgets
      Body: '{"widgets": 1e400}'
  HugeNumberArray:
    Type: AWS::CloudWatch::OmniDashboard
    Properties:
      SpaceId: a1b2c3d4-5e6f-4a3b-8c9d-0e1f2a3b4c5d
      Name: huge-number-array
      Body: '[1e400]'
  TrailingText:
    Type: AWS::CloudWatch::OmniDashboard
    Properties:
      SpaceId: a1b2c3d4-5e6f-4a3b-8c9d-0e1f2a3b4c5d
      Name: trailing-text
      Body: '{"panels": []} {}'
  EmptyObject:
    Type: AWS::CloudWatch::OmniDashboard
    Properties:
      SpaceId: a1b2c3d4-5e6f-4a3b-8c9d-0e1f2a3b4c5d
      Name: empty-object
      Body: '{}'
  NullPanels:
    Type: AWS::CloudWatch::OmniDashboard
    Properties:
      SpaceId: a1b2c3d4-5e6f-4a3b-8c9d-0e1f2a3b4c5d
      Name: null-panels
      Body: '{"panels": null}'
"#;
    let (rego, cel) = engines();
    let rego_findings = selected_findings_with_spans(&rego, template, &["E9024"]);
    let cel_findings = selected_findings_with_spans(&cel, template, &["E9024"]);
    assert_eq!(rego_findings, cel_findings, "E9024 diagnostics must be identical across engines");
    let flagged: Vec<String> = selected_findings(&rego, template, &["E9024"])
        .iter()
        .filter_map(|finding| {
            let mut fields = finding.split('|');
            let resource = fields.nth(2)?;
            let message = fields.nth(1)?;
            Some(format!("{resource}: {message}"))
        })
        .collect();
    let shape = "Body must be a JSON object whose only top-level member is a 'panels' array";
    assert_eq!(
        flagged,
        [
            format!("DuplicatePanels: {shape}"),
            format!("EmptyObject: {shape}"),
            format!("HugeNumberArray: {shape}"),
            format!("HugeNumberWidgets: {shape}"),
            format!("NullPanels: {shape}"),
            "TrailingText: Body is not valid JSON".to_string(),
        ]
    );
}

#[test]
fn bundled_extensions_report_their_registered_rule_in_every_engine() {
    let template = include_str!("../../resources/templates/bad/schema_extension_rule_owners.yaml");
    let cases = [
        ("E1158", "TopicSubscription"),
        ("E1160", "CertificateProvider"),
        ("E3633", "Stream"),
        ("E3634", "Queue"),
        ("E3638", "Table"),
        ("E3661", "Health"),
        ("E3674", "Interface"),
        ("E3686", "Cluster"),
        ("E3693", "Cluster"),
        ("E3695", "Cache"),
        ("E3711", "Target"),
        ("E3713", "Task"),
        ("E3721", "Replica"),
        ("E3722", "Distribution"),
        ("E3725", "FileSystem"),
        ("W3672", "LaunchTemplate"),
        ("W3673", "Instance"),
        ("W3690", "Cluster"),
        ("W3702", "Function"),
        ("W3703", "Gateway"),
    ];
    let mut selected_rules = cases.map(|(rule, _)| rule).to_vec();
    selected_rules.push("E3671");
    let findings = findings_from_all_engines(template, &selected_rules);
    assert_eq!(findings[0], findings[1]);
    assert_eq!(findings[1], findings[2]);
    assert!(findings[0].iter().all(|finding| !finding.starts_with("E3671")), "{:?}", findings[0]);
    let missing: Vec<_> = cases
        .iter()
        .filter(|(id, resource)| {
            !findings[0].iter().any(|finding| finding.starts_with(id) && finding.contains(&format!("|{resource}|")))
        })
        .collect();
    assert!(missing.is_empty(), "missing extension findings {missing:?}");
}

#[test]
fn tcp_minus_one_pair_is_outside_the_port_range_in_every_engine() {
    let template = include_str!("../../resources/templates/bad/E3688_minus_one_port_pairs.yaml");
    let findings = findings_from_all_engines(template, &["F3034"]);
    assert_eq!(findings[0], findings[1]);
    assert_eq!(findings[1], findings[2]);
    for port in ["FromPort", "ToPort"] {
        assert!(findings[0].iter().any(|finding| finding.contains(&format!("|NegativeTcpPair|Properties.{port}|"))));
    }
}

#[test]
fn latest_lambda_qualifier_is_valid_for_certificate_provider() {
    let template = r#"Resources:
  CertificateProvider:
    Type: AWS::IoT::CertificateProvider
    Properties:
      LambdaFunctionArn: arn:aws:lambda:us-east-1:123456789012:function:issuer:$LATEST
      AccountDefaultForOperations: [CreateCertificateFromCsr]
"#;
    for findings in findings_from_all_engines(template, &["E1160"]) {
        assert!(findings.is_empty(), "{findings:?}");
    }
}

#[test]
fn unresolved_cluster_settings_and_indirect_references_stay_silent() {
    let template = r#"Resources:
  Cluster:
    Type: AWS::RDS::DBCluster
    Properties:
      Engine: aurora-mysql
      StorageEncrypted: !ImportValue ClusterEncryption
  Member:
    Type: AWS::RDS::DBInstance
    Properties:
      DBClusterIdentifier: !Ref Cluster
      StorageEncrypted: true
  OtherCluster:
    Type: AWS::RDS::DBCluster
    Properties:
      Engine: aurora-mysql
      StorageEncrypted: false
  OtherMember:
    Type: AWS::RDS::DBInstance
    Properties:
      DBClusterIdentifier: !Sub '${OtherCluster}-replica'
      StorageEncrypted: true
  MemberWithEndpointAsIdentifier:
    Type: AWS::RDS::DBInstance
    Properties:
      DBClusterIdentifier: !GetAtt OtherCluster.Endpoint.Address
      StorageEncrypted: true
"#;
    for findings in findings_from_all_engines(template, &["E3709"]) {
        assert!(findings.is_empty(), "{findings:?}");
    }
}

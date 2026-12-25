# cloudformation-validate vs cfn-lint - Parity Report

> Generated: 2026-12-25 03:59:46
> Engine: **composite**
> Detail level: **detailed**
> Matching: exact rule IDs before aliases at `(rule_id, resource_id, path)`, then `(rule_id, resource_id)`, with SAM fallback
> Templates compared: **47**

## Terminology

| Term | Meaning |
|------|---------|
| **TP** (True Positive) | Engine and cfn-lint agree - correct finding |
| **FP** (False Positive) | Engine reports it, cfn-lint doesn't - noise or engine bug |
| **EE** (Engine Extra) | Correct engine finding that cfn-lint does not cover |
| **FN** (False Negative) | cfn-lint expects it, engine misses it - gap in coverage |
| **Precision** | TP/(TP+FP) - excludes Engine Extra from noise count |
| **Recall** | TP/(TP+FN) - how much of what cfn-lint expects the engine catches |
| **F1** | Harmonic mean of Precision and Recall - single quality score |

## Summary

| Metric | Value |
|--------|------:|
| True Positives | 508 |
| False Positives (engine bugs) | 44 |
| Engine Extra (correct, cfn-lint gap) | 865 |
| False Negatives (engine misses) | 10 |
| Precision | 92.03% |
| Recall | 98.07% |
| F1 | 94.95% |
| Unique rules detected | 65 |
| Perfect templates | 26/47 |
| Location mismatches (matched pairs) | 1 |

### By Severity

| Severity | TP | FP | EE | FN | Precision | Recall |
|----------|---:|---:|---:|---:|----------:|-------:|
| Fatal | 149 | 2 | 1 | 6 | 98.68% | 96.13% |
| Error | 28 | 4 | 0 | 3 | 87.50% | 90.32% |
| Warning | 172 | 0 | 96 | 1 | 100.00% | 99.42% |
| Info | 159 | 38 | 768 | 0 | 80.71% | 100.00% |

## False Negatives - 10 missed findings across 8 rules

These are diagnostics cfn-lint expects but the engine does not report.

### F3002 - 2 missed - Resource properties are invalid

- **F3002** (cfn-lint: E3002) `myFunctionRole` → `Properties.KeySchema.0.KeyType` L73 in `bad_transform_serverless_template_yaml`
  > 'HASH' was expected
- **F3002** (cfn-lint: E3002) `NetworkInterface` → `Properties` L9 in `integration_aws-ec2-networkinterface_yaml`
  > {'Description': 'a network interface', 'GroupSet': [{'Ref': 'SecurityGroupId'}], 'SourceDestCheck': False, 'SubnetId': {'Ref': 'SubnetId'}, 'Ipv6Addresses': [{'Ipv6Address': 'abc'}], 'Ipv6AddressCount

### F3003 - 2 missed - Required Resource properties are missing

- **F3003** (cfn-lint: E3003) `AppName` → `Properties` L58 in `bad_transform_serverless_template_yaml`
  > 'Location' is a required property
- **F3003** (cfn-lint: E3003) `ExampleLayer` → `Properties` L52 in `bad_transform_serverless_template_yaml`
  > 'ContentUri' is a required property

### E2533 - 1 missed - Check if Lambda Function Runtimes are updatable

- **E2533** `myFunction` → `Properties.Runtime` L9 in `bad_transform_serverless_template_yaml`
  > Runtime 'nodejs4.3' was deprecated on '2020-03-05'. Creation was disabled on '2020-02-03' and update on '2020-03-05'. Please consider updating to 'nodejs24.x'

### E3039 - 1 missed - AttributeDefinitions / KeySchemas mismatch

- **E3039** `myFunctionRole` → `Properties` L68 in `bad_transform_serverless_template_yaml`
  > The set of Attributes in AttributeDefinitions: [] and KeySchemas: ['String'] must match at Resources/myFunctionRole/Properties

### E9004 - 1 missed - GetAtt validation of parameters

- **E9004** (cfn-lint: E1010) `SsmParameter` → `Properties.Value.Fn::GetAtt` L18 in `integration_getatt-types_yaml`
  > {'Fn::GetAtt': ['CapacityReservation', 'InstanceCount']} is not of type 'string'

### F3012 - 1 missed - Check resource properties values

- **F3012** (cfn-lint: E3012) `myFunctionRole` → `Properties.KeySchema` L70 in `bad_transform_serverless_template_yaml`
  > [{'AttributeName': 'String', 'KeyType': 'String'}] is not of type 'object', 'string'

### F3018 - 1 missed - Check Properties that need only one of a list of properties

- **F3018** (cfn-lint: E3018) `myFunctionRole` → `Properties.KeySchema` L70 in `bad_transform_serverless_template_yaml`
  > [{'AttributeName': 'String', 'KeyType': 'String'}] is not valid under any of the given schemas

### W1030 - 1 missed - Validate the values that come from a Ref function

- **W1030** → `Parameters.pSecurityAlarmTopic.Default` L198 in `quickstart_nist_application_yaml`
  > {'Ref': 'pSecurityAlarmTopic'} does not match '^(arn:(aws[A-Za-z\\-]*?|\\*):[^:]+:[^:]*(:(?:\\d{12}|\\*|aws)?:.+|)|\\*)$' when 'Ref' is resolved at 'Resources/rPostProcInstanceRole/Properties/Policies

## False Positives - 44 extra findings across 5 rules

These are diagnostics the engine reports but cfn-lint does not expect (potential bugs).

### I4010 - 24 extra - Template or architecture-relevant resource has no Context block

- **I4010** `MyCognitoUserPool` (AWS::Cognito::UserPool) L3 in `bad_resources_cognito_userpool_tag_is_list_yaml`
  > Resources without a Metadata.com.aws.cloudformation.Context block: MyCognitoUserPool (AWS::Cognito::UserPool).
- **I4010** → `Metadata` L24 in `good_conditions_yaml`
  > The template has no top-level Metadata.com.aws.cloudformation.Context block describing its architecture.
- **I4010** `myInstance` (AWS::EC2::Instance) L25 in `good_conditions_yaml`
  > Resources without a Metadata.com.aws.cloudformation.Context block: myInstance (AWS::EC2::Instance), CloudFrontDistribution (AWS::CloudFront::Distribution).
- **I4010** → `Metadata` L11 in `good_functions_get_stack_output_yaml`
  > The template has no top-level Metadata.com.aws.cloudformation.Context block describing its architecture.
- **I4010** `Topic1` (AWS::SNS::Topic) L13 in `good_functions_get_stack_output_yaml`
  > Resources without a Metadata.com.aws.cloudformation.Context block: Topic1 (AWS::SNS::Topic), Topic2 (AWS::SNS::Topic), Topic3 (AWS::SNS::Topic), Topic4 (AWS::SNS::Topic), Topic5 (AWS::SNS::Topic), Top
- **I4010** → `Metadata` L30 in `good_generic_yaml`
  > The template has no top-level Metadata.com.aws.cloudformation.Context block describing its architecture.
- **I4010** `RootRole` (AWS::IAM::Role) L33 in `good_generic_yaml`
  > Resources without a Metadata.com.aws.cloudformation.Context block: RootRole (AWS::IAM::Role), RootInstanceProfile (AWS::IAM::InstanceProfile), MyEC2Instance (AWS::EC2::Instance), mySnsTopic (AWS::SNS:
- **I4010** `IamPipeline` (AWS::CloudFormation::Stack) L5 in `good_minimal_yaml`
  > Resources without a Metadata.com.aws.cloudformation.Context block: IamPipeline (AWS::CloudFormation::Stack).
- **I4010** `TestPipeline` (AWS::CodePipeline::Pipeline) L5 in `good_resources_codepipeline_yaml`
  > Resources without a Metadata.com.aws.cloudformation.Context block: TestPipeline (AWS::CodePipeline::Pipeline).
- **I4010** `MyCognitoUserPool` (AWS::Cognito::UserPool) L3 in `good_resources_cognito_userpool_tag_is_string_map_yaml`
  > Resources without a Metadata.com.aws.cloudformation.Context block: MyCognitoUserPool (AWS::Cognito::UserPool).
- **I4010** `Function` (AWS::Serverless::Function) L14 in `good_transform_list_transform_many_yaml`
  > Resources without a Metadata.com.aws.cloudformation.Context block: Function (AWS::Serverless::Function).
- **I4010** `SkillFunction` (AWS::Lambda::Function) L7 in `good_transform_list_transform_not_sam_yaml`
  > Resources without a Metadata.com.aws.cloudformation.Context block: SkillFunction (AWS::Lambda::Function).
- **I4010** `SkillFunction` (AWS::Serverless::Function) L15 in `good_transform_list_transform_yaml`
  > Resources without a Metadata.com.aws.cloudformation.Context block: SkillFunction (AWS::Serverless::Function).
- **I4010** → `Metadata` L4 in `good_transform_serverless_api_yaml`
  > The template has no top-level Metadata.com.aws.cloudformation.Context block describing its architecture.
- **I4010** `myFunction` (AWS::Serverless::Function) L5 in `good_transform_serverless_api_yaml`
  > Resources without a Metadata.com.aws.cloudformation.Context block: myFunction (AWS::Serverless::Function), myApi (AWS::Serverless::Api).
- **I4010** → `Metadata` L4 in `good_transform_serverless_function_yaml`
  > The template has no top-level Metadata.com.aws.cloudformation.Context block describing its architecture.
- **I4010** `myApi` (AWS::Serverless::Api) L5 in `good_transform_serverless_function_yaml`
  > Resources without a Metadata.com.aws.cloudformation.Context block: myApi (AWS::Serverless::Api), myFunction (AWS::Serverless::Function), myBucket (AWS::S3::Bucket).
- **I4010** `myFunction` (AWS::Serverless::Function) L10 in `good_transform_serverless_globals_yaml`
  > Resources without a Metadata.com.aws.cloudformation.Context block: myFunction (AWS::Serverless::Function).
- **I4010** → `Metadata` L8 in `good_transform_serverless_ignore_globals_yaml`
  > The template has no top-level Metadata.com.aws.cloudformation.Context block describing its architecture.
- **I4010** `IgnoredFunction` (AWS::Serverless::Function) L9 in `good_transform_serverless_ignore_globals_yaml`
  > Resources without a Metadata.com.aws.cloudformation.Context block: IgnoredFunction (AWS::Serverless::Function), SelectiveIgnoreFunction (AWS::Serverless::Function), InheritsGlobalsFunction (AWS::Serve
- **I4010** → `Metadata` L4 in `good_transform_yaml`
  > The template has no top-level Metadata.com.aws.cloudformation.Context block describing its architecture.
- **I4010** `MyServerlessFunctionLogicalID` (AWS::Serverless::Function) L5 in `good_transform_yaml`
  > Resources without a Metadata.com.aws.cloudformation.Context block: MyServerlessFunctionLogicalID (AWS::Serverless::Function), ExampleLayer (AWS::Serverless::LayerVersion), AppName (AWS::Serverless::Ap
- **I4010** → `Metadata` L111 in `issues_sam_w_conditions_yaml`
  > The template has no top-level Metadata.com.aws.cloudformation.Context block describing its architecture.
- **I4010** `DeniedPolicies` (AWS::IAM::ManagedPolicy) L115 in `issues_sam_w_conditions_yaml`
  > Resources without a Metadata.com.aws.cloudformation.Context block: DeniedPolicies (AWS::IAM::ManagedPolicy), LogMonitoringPolicy (AWS::IAM::ManagedPolicy), TenantInfoReadPolicy (AWS::IAM::ManagedPolic

### I3011 - 14 extra - Check stateful resources have a set UpdateReplacePolicy/DeletionPolicy

- **I3011** `MyCognitoUserPool` (AWS::Cognito::UserPool) L3 in `bad_resources_cognito_userpool_tag_is_list_yaml`
  > 'DeletionPolicy' is a required property (The default action when replacing/removing a resource is to delete it. Set explicit values for stateful resource)
- **I3011** `MyCognitoUserPool` (AWS::Cognito::UserPool) L3 in `bad_resources_cognito_userpool_tag_is_list_yaml`
  > 'UpdateReplacePolicy' is a required property (The default action when replacing/removing a resource is to delete it. Set explicit values for stateful resource)
- **I3011** `MyCognitoUserPool` (AWS::Cognito::UserPool) L3 in `good_resources_cognito_userpool_tag_is_string_map_yaml`
  > 'DeletionPolicy' is a required property (The default action when replacing/removing a resource is to delete it. Set explicit values for stateful resource)
- **I3011** `MyCognitoUserPool` (AWS::Cognito::UserPool) L3 in `good_resources_cognito_userpool_tag_is_string_map_yaml`
  > 'UpdateReplacePolicy' is a required property (The default action when replacing/removing a resource is to delete it. Set explicit values for stateful resource)
- **I3011** `AppName` (AWS::Serverless::Application) L18 in `good_transform_yaml`
  > 'DeletionPolicy' is a required property (The default action when replacing/removing a resource is to delete it. Set explicit values for stateful resource)
- **I3011** `AppName` (AWS::Serverless::Application) L18 in `good_transform_yaml`
  > 'UpdateReplacePolicy' is a required property (The default action when replacing/removing a resource is to delete it. Set explicit values for stateful resource)
- **I3011** `DmdEventsDeadLetterQueue` (AWS::SQS::Queue) L339 in `issues_sam_w_conditions_yaml`
  > 'DeletionPolicy' is a required property (The default action when replacing/removing a resource is to delete it. Set explicit values for stateful resource)
- **I3011** `DmdEventsDeadLetterQueue` (AWS::SQS::Queue) L339 in `issues_sam_w_conditions_yaml`
  > 'UpdateReplacePolicy' is a required property (The default action when replacing/removing a resource is to delete it. Set explicit values for stateful resource)
- **I3011** `DmdEventsQueue` (AWS::SQS::Queue) L328 in `issues_sam_w_conditions_yaml`
  > 'DeletionPolicy' is a required property (The default action when replacing/removing a resource is to delete it. Set explicit values for stateful resource)
- **I3011** `DmdEventsQueue` (AWS::SQS::Queue) L328 in `issues_sam_w_conditions_yaml`
  > 'UpdateReplacePolicy' is a required property (The default action when replacing/removing a resource is to delete it. Set explicit values for stateful resource)
- **I3011** `VmdEventsDeadLetterQueue` (AWS::SQS::Queue) L214 in `issues_sam_w_conditions_yaml`
  > 'DeletionPolicy' is a required property (The default action when replacing/removing a resource is to delete it. Set explicit values for stateful resource)
- **I3011** `VmdEventsDeadLetterQueue` (AWS::SQS::Queue) L214 in `issues_sam_w_conditions_yaml`
  > 'UpdateReplacePolicy' is a required property (The default action when replacing/removing a resource is to delete it. Set explicit values for stateful resource)
- **I3011** `VmdEventsQueue` (AWS::SQS::Queue) L203 in `issues_sam_w_conditions_yaml`
  > 'DeletionPolicy' is a required property (The default action when replacing/removing a resource is to delete it. Set explicit values for stateful resource)
- **I3011** `VmdEventsQueue` (AWS::SQS::Queue) L203 in `issues_sam_w_conditions_yaml`
  > 'UpdateReplacePolicy' is a required property (The default action when replacing/removing a resource is to delete it. Set explicit values for stateful resource)

### E0001 - 3 extra

- **E0001** `AppName` (AWS::Serverless::Application) → `Properties/Location` L56 in `bad_transform_serverless_template_yaml`
  > Error transforming template: Resource with id [AppName] is invalid. Resource is missing the required [Location] property.
- **E0001** `ExampleLayer` (AWS::Serverless::LayerVersion) → `Properties/ContentUri` L50 in `bad_transform_serverless_template_yaml`
  > Error transforming template: Resource with id [ExampleLayer] is invalid. Missing required property 'ContentUri'.
- **E0001** `myFunction` (AWS::Serverless::Function) → `Properties/Events/MyTimer` L39 in `bad_transform_serverless_template_yaml`
  > Error transforming template: Resource with id [myFunctionMyTimer] is invalid. Missing required property 'Schedule'.

### F3020 - 2 extra - Validate that when a property is specified another property should be excluded

- **F3020** `NetworkInterface` (AWS::EC2::NetworkInterface) → `Properties.Ipv6AddressCount` L17 in `integration_aws-ec2-networkinterface_yaml`
  > 'Ipv6AddressCount' should not be included with 'Ipv6Addresses'
- **F3020** `NetworkInterface` (AWS::EC2::NetworkInterface) → `Properties.Ipv6Addresses` L15 in `integration_aws-ec2-networkinterface_yaml`
  > 'Ipv6Addresses' should not be included with 'Ipv6AddressCount'

### E2533 - 1 extra - Check if Lambda Function Runtimes are updatable

- **E2533** `rAMIComplianceFunction` (AWS::Lambda::Function) → `Properties.Runtime` L94 in `quickstart_nist_config_rules_yaml`
  > Runtime 'nodejs' was deprecated on '2016-08-30'. Creation was disabled on '2016-09-30', and updates were disabled on '2016-10-31'. Please consider updating to 'nodejs24.x'

## Engine Extra - 865 correct findings across 12 rules

These are correct diagnostics the engine reports that cfn-lint does not cover.

### I9001 - 556 findings

- **I9001** `myInstance` (AWS::EC2::Instance) → `Properties.ImageId` L28 in `good_conditions_yaml`
  > Property 'ImageId' is create-only; updating it will cause resource replacement
- **I9001** `ElasticLoadBalancer` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.AvailabilityZones` L124 in `good_generic_yaml`
  > Property 'AvailabilityZones' is conditionally create-only; updating it may cause resource replacement
- **I9001** `ElasticLoadBalancer` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.HealthCheck` L133 in `good_generic_yaml`
  > Property 'HealthCheck' is conditionally create-only; updating it may cause resource replacement
- **I9001** `MyEC2Instance` (AWS::EC2::Instance) → `Properties.BlockDeviceMappings` L79 in `good_generic_yaml`
  > Property 'BlockDeviceMappings' is conditionally create-only; updating it may cause resource replacement
- **I9001** `MyEC2Instance` (AWS::EC2::Instance) → `Properties.ImageId` L75 in `good_generic_yaml`
  > Property 'ImageId' is create-only; updating it will cause resource replacement
- **I9001** `MyEC2Instance` (AWS::EC2::Instance) → `Properties.InstanceType` L76 in `good_generic_yaml`
  > Property 'InstanceType' is conditionally create-only; updating it may cause resource replacement
- **I9001** `MyEC2Instance` (AWS::EC2::Instance) → `Properties.KeyName` L77 in `good_generic_yaml`
  > Property 'KeyName' is create-only; updating it will cause resource replacement
- **I9001** `MyEC2Instance` (AWS::EC2::Instance) → `Properties.NetworkInterfaces` L86 in `good_generic_yaml`
  > Property 'NetworkInterfaces' is create-only; updating it will cause resource replacement
- **I9001** `MyEC2Instance` (AWS::EC2::Instance) → `Properties.UserData` L88 in `good_generic_yaml`
  > Property 'UserData' is conditionally create-only; updating it may cause resource replacement
- **I9001** `MyEC2Instance1` (AWS::EC2::Instance) → `Properties.BlockDeviceMappings` L98 in `good_generic_yaml`
  > Property 'BlockDeviceMappings' is conditionally create-only; updating it may cause resource replacement
- **I9001** `MyEC2Instance1` (AWS::EC2::Instance) → `Properties.ImageId` L95 in `good_generic_yaml`
  > Property 'ImageId' is create-only; updating it will cause resource replacement
- **I9001** `MyEC2Instance1` (AWS::EC2::Instance) → `Properties.InstanceType` L96 in `good_generic_yaml`
  > Property 'InstanceType' is conditionally create-only; updating it may cause resource replacement
- **I9001** `MyEC2Instance1` (AWS::EC2::Instance) → `Properties.KeyName` L97 in `good_generic_yaml`
  > Property 'KeyName' is create-only; updating it will cause resource replacement
- **I9001** `MyEC2Instance1` (AWS::EC2::Instance) → `Properties.NetworkInterfaces` L106 in `good_generic_yaml`
  > Property 'NetworkInterfaces' is create-only; updating it will cause resource replacement
- **I9001** `MyEC2Instance1` (AWS::EC2::Instance) → `Properties.UserData` L113 in `good_generic_yaml`
  > Property 'UserData' is conditionally create-only; updating it may cause resource replacement
- **I9001** `RootInstanceProfile` (AWS::IAM::InstanceProfile) → `Properties.Path` L69 in `good_generic_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement
- **I9001** `RootRole` (AWS::IAM::Role) → `Properties.Path` L45 in `good_generic_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement
- **I9001** `TestPipeline` (AWS::CodePipeline::Pipeline) → `Properties.Name` L8 in `good_resources_codepipeline_yaml`
  > Property 'Name' is create-only; updating it will cause resource replacement
- **I9001** `Subnet` (AWS::EC2::Subnet) → `Properties.AvailabilityZone` L6 in `integration_availability-zones_yaml`
  > Property 'AvailabilityZone' is create-only; updating it will cause resource replacement
- **I9001** `Subnet` (AWS::EC2::Subnet) → `Properties.AvailabilityZoneId` L5 in `integration_availability-zones_yaml`
  > Property 'AvailabilityZoneId' is create-only; updating it will cause resource replacement
- **I9001** `Subnet` (AWS::EC2::Subnet) → `Properties.CidrBlock` L10 in `integration_availability-zones_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `Subnet` (AWS::EC2::Subnet) → `Properties.VpcId` L11 in `integration_availability-zones_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `Table1` (AWS::DynamoDB::Table) → `Properties.KeySchema` L16 in `integration_aws-dynamodb-table_yaml`
  > Property 'KeySchema' is conditionally create-only; updating it may cause resource replacement
- **I9001** `Table1` (AWS::DynamoDB::Table) → `Properties.TableName` L12 in `integration_aws-dynamodb-table_yaml`
  > Property 'TableName' is create-only; updating it will cause resource replacement
- **I9001** `Table2` (AWS::DynamoDB::Table) → `Properties.KeySchema` L35 in `integration_aws-dynamodb-table_yaml`
  > Property 'KeySchema' is conditionally create-only; updating it may cause resource replacement
- **I9001** `Table2` (AWS::DynamoDB::Table) → `Properties.TableName` L31 in `integration_aws-dynamodb-table_yaml`
  > Property 'TableName' is create-only; updating it will cause resource replacement
- **I9001** `Table3` (AWS::DynamoDB::Table) → `Properties.KeySchema` L59 in `integration_aws-dynamodb-table_yaml`
  > Property 'KeySchema' is conditionally create-only; updating it may cause resource replacement
- **I9001** `Table3` (AWS::DynamoDB::Table) → `Properties.TableName` L50 in `integration_aws-dynamodb-table_yaml`
  > Property 'TableName' is create-only; updating it will cause resource replacement
- **I9001** `Instance` (AWS::EC2::Instance) → `Properties.ImageId` L11 in `integration_aws-ec2-instance_yaml`
  > Property 'ImageId' is create-only; updating it will cause resource replacement
- **I9001** `Instance` (AWS::EC2::Instance) → `Properties.InstanceType` L12 in `integration_aws-ec2-instance_yaml`
  > Property 'InstanceType' is conditionally create-only; updating it may cause resource replacement
- **I9001** `Instance` (AWS::EC2::Instance) → `Properties.NetworkInterfaces` L13 in `integration_aws-ec2-instance_yaml`
  > Property 'NetworkInterfaces' is create-only; updating it will cause resource replacement
- **I9001** `NetworkInterface` (AWS::EC2::NetworkInterface) → `Properties.SubnetId` L7 in `integration_aws-ec2-instance_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `LaunchTemplate` (AWS::EC2::LaunchTemplate) → `Properties.LaunchTemplateName` L14 in `integration_aws-ec2-launchtemplate_yaml`
  > Property 'LaunchTemplateName' is create-only; updating it will cause resource replacement
- **I9001** `NetworkInterface` (AWS::EC2::NetworkInterface) → `Properties.SubnetId` L14 in `integration_aws-ec2-networkinterface_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `Subnet1` (AWS::EC2::Subnet) → `Properties.CidrBlock` L9 in `integration_aws-ec2-subnet_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `Subnet1` (AWS::EC2::Subnet) → `Properties.Ipv4NetmaskLength` L10 in `integration_aws-ec2-subnet_yaml`
  > Property 'Ipv4NetmaskLength' is create-only; updating it will cause resource replacement
- **I9001** `Subnet1` (AWS::EC2::Subnet) → `Properties.VpcId` L8 in `integration_aws-ec2-subnet_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `Subnet2` (AWS::EC2::Subnet) → `Properties.VpcId` L14 in `integration_aws-ec2-subnet_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `Subnet3` (AWS::EC2::Subnet) → `Properties.Ipv4IpamPoolId` L19 in `integration_aws-ec2-subnet_yaml`
  > Property 'Ipv4IpamPoolId' is create-only; updating it will cause resource replacement
- **I9001** `Subnet3` (AWS::EC2::Subnet) → `Properties.VpcId` L18 in `integration_aws-ec2-subnet_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `Subnet4` (AWS::EC2::Subnet) → `Properties.CidrBlock` L24 in `integration_aws-ec2-subnet_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `Subnet4` (AWS::EC2::Subnet) → `Properties.Ipv6CidrBlock` L25 in `integration_aws-ec2-subnet_yaml`
  > Property 'Ipv6CidrBlock' is conditionally create-only; updating it may cause resource replacement
- **I9001** `Subnet4` (AWS::EC2::Subnet) → `Properties.VpcId` L23 in `integration_aws-ec2-subnet_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `Subnet5` (AWS::EC2::Subnet) → `Properties.CidrBlock` L30 in `integration_aws-ec2-subnet_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `Subnet5` (AWS::EC2::Subnet) → `Properties.Ipv4IpamPoolId` L31 in `integration_aws-ec2-subnet_yaml`
  > Property 'Ipv4IpamPoolId' is create-only; updating it will cause resource replacement
- **I9001** `Subnet5` (AWS::EC2::Subnet) → `Properties.Ipv4NetmaskLength` L32 in `integration_aws-ec2-subnet_yaml`
  > Property 'Ipv4NetmaskLength' is create-only; updating it will cause resource replacement
- **I9001** `Subnet5` (AWS::EC2::Subnet) → `Properties.VpcId` L29 in `integration_aws-ec2-subnet_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `AuroraCluster` (AWS::RDS::DBCluster) → `Properties.Engine` L112 in `integration_cfn-gather_yaml`
  > Property 'Engine' is conditionally create-only; updating it may cause resource replacement
- **I9001** `AuroraCluster` (AWS::RDS::DBCluster) → `Properties.MasterUsername` L113 in `integration_cfn-gather_yaml`
  > Property 'MasterUsername' is conditionally create-only; updating it may cause resource replacement
- **I9001** `AwsvpcTaskDef` (AWS::ECS::TaskDefinition) → `Properties.ContainerDefinitions` L28 in `integration_cfn-gather_yaml`
  > Property 'ContainerDefinitions' is create-only; updating it will cause resource replacement
- **I9001** `AwsvpcTaskDef` (AWS::ECS::TaskDefinition) → `Properties.NetworkMode` L27 in `integration_cfn-gather_yaml`
  > Property 'NetworkMode' is create-only; updating it will cause resource replacement
- **I9001** `BadEngineInstance` (AWS::RDS::DBInstance) → `Properties.DBClusterIdentifier` L118 in `integration_cfn-gather_yaml`
  > Property 'DBClusterIdentifier' is create-only; updating it will cause resource replacement
- **I9001** `BadEngineInstance` (AWS::RDS::DBInstance) → `Properties.Engine` L120 in `integration_cfn-gather_yaml`
  > Property 'Engine' is conditionally create-only; updating it may cause resource replacement
- **I9001** `CognitoAuthorizer` (AWS::ApiGateway::Authorizer) → `Properties.RestApiId` L57 in `integration_cfn-gather_yaml`
  > Property 'RestApiId' is create-only; updating it will cause resource replacement
- **I9001** `Deployment` (AWS::ApiGateway::Deployment) → `Properties.RestApiId` L78 in `integration_cfn-gather_yaml`
  > Property 'RestApiId' is create-only; updating it will cause resource replacement
- **I9001** `FargateService` (AWS::ECS::Service) → `Properties.LaunchType` L17 in `integration_cfn-gather_yaml`
  > Property 'LaunchType' is conditionally create-only; updating it may cause resource replacement
- **I9001** `FifoMapping` (AWS::Lambda::EventSourceMapping) → `Properties.EventSourceArn` L105 in `integration_cfn-gather_yaml`
  > Property 'EventSourceArn' is create-only; updating it will cause resource replacement
- **I9001** `FifoProcessor` (AWS::Lambda::Function) → `Properties.FunctionName` L94 in `integration_cfn-gather_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `FifoQueue` (AWS::SQS::Queue) → `Properties.FifoQueue` L40 in `integration_cfn-gather_yaml`
  > Property 'FifoQueue' is create-only; updating it will cause resource replacement
- **I9001** `FifoQueue` (AWS::SQS::Queue) → `Properties.QueueName` L41 in `integration_cfn-gather_yaml`
  > Property 'QueueName' is create-only; updating it will cause resource replacement
- **I9001** `MethodBadAuth` (AWS::ApiGateway::Method) → `Properties.HttpMethod` L67 in `integration_cfn-gather_yaml`
  > Property 'HttpMethod' is create-only; updating it will cause resource replacement
- **I9001** `MethodBadAuth` (AWS::ApiGateway::Method) → `Properties.ResourceId` L66 in `integration_cfn-gather_yaml`
  > Property 'ResourceId' is create-only; updating it will cause resource replacement
- **I9001** `MethodBadAuth` (AWS::ApiGateway::Method) → `Properties.RestApiId` L65 in `integration_cfn-gather_yaml`
  > Property 'RestApiId' is create-only; updating it will cause resource replacement
- **I9001** `SqsFifoQueue` (AWS::SQS::Queue) → `Properties.FifoQueue` L89 in `integration_cfn-gather_yaml`
  > Property 'FifoQueue' is create-only; updating it will cause resource replacement
- **I9001** `SqsFifoQueue` (AWS::SQS::Queue) → `Properties.QueueName` L90 in `integration_cfn-gather_yaml`
  > Property 'QueueName' is create-only; updating it will cause resource replacement
- **I9001** `StageBadApi` (AWS::ApiGateway::Stage) → `Properties.RestApiId` L82 in `integration_cfn-gather_yaml`
  > Property 'RestApiId' is create-only; updating it will cause resource replacement
- **I9001** `StageBadApi` (AWS::ApiGateway::Stage) → `Properties.StageName` L84 in `integration_cfn-gather_yaml`
  > Property 'StageName' is create-only; updating it will cause resource replacement
- **I9001** `StandardDLQ` (AWS::SQS::Queue) → `Properties.FifoQueue` L48 in `integration_cfn-gather_yaml`
  > Property 'FifoQueue' is create-only; updating it will cause resource replacement
- **I9001** `TaskDef` (AWS::ECS::TaskDefinition) → `Properties.ContainerDefinitions` L10 in `integration_cfn-gather_yaml`
  > Property 'ContainerDefinitions' is create-only; updating it will cause resource replacement
- **I9001** `TaskDef` (AWS::ECS::TaskDefinition) → `Properties.NetworkMode` L7 in `integration_cfn-gather_yaml`
  > Property 'NetworkMode' is create-only; updating it will cause resource replacement
- **I9001** `TaskDef` (AWS::ECS::TaskDefinition) → `Properties.RequiresCompatibilities` L8 in `integration_cfn-gather_yaml`
  > Property 'RequiresCompatibilities' is create-only; updating it will cause resource replacement
- **I9001** `CustomResource` (AWS::CloudFormation::CustomResource) → `Properties.ServiceToken` L11 in `integration_custom-resources_yaml`
  > Property 'ServiceToken' is create-only; updating it will cause resource replacement
- **I9001** `Broker` (AWS::AmazonMQ::Broker) → `Properties.BrokerName` L30 in `integration_dynamic-references_yaml`
  > Property 'BrokerName' is create-only; updating it will cause resource replacement
- **I9001** `Broker` (AWS::AmazonMQ::Broker) → `Properties.DeploymentMode` L24 in `integration_dynamic-references_yaml`
  > Property 'DeploymentMode' is create-only; updating it will cause resource replacement
- **I9001** `Broker` (AWS::AmazonMQ::Broker) → `Properties.EngineType` L25 in `integration_dynamic-references_yaml`
  > Property 'EngineType' is create-only; updating it will cause resource replacement
- **I9001** `Broker` (AWS::AmazonMQ::Broker) → `Properties.PubliclyAccessible` L31 in `integration_dynamic-references_yaml`
  > Property 'PubliclyAccessible' is create-only; updating it will cause resource replacement
- **I9001** `SESEventSourceMapping` (AWS::Lambda::EventSourceMapping) → `Properties.EventSourceArn` L9 in `integration_dynamic-references_yaml`
  > Property 'EventSourceArn' is create-only; updating it will cause resource replacement
- **I9001** `SESEventSourceMappingBadDynamicReference` (AWS::Lambda::EventSourceMapping) → `Properties.EventSourceArn` L16 in `integration_dynamic-references_yaml`
  > Property 'EventSourceArn' is create-only; updating it will cause resource replacement
- **I9001** `SESEventSourceMappingSpaces` (AWS::Lambda::EventSourceMapping) → `Properties.EventSourceArn` L37 in `integration_dynamic-references_yaml`
  > Property 'EventSourceArn' is create-only; updating it will cause resource replacement
- **I9001** `Instance1` (AWS::EC2::Instance) → `Properties.ImageId` L28 in `integration_formats_yaml`
  > Property 'ImageId' is create-only; updating it will cause resource replacement
- **I9001** `Instance1` (AWS::EC2::Instance) → `Properties.InstanceType` L29 in `integration_formats_yaml`
  > Property 'InstanceType' is conditionally create-only; updating it may cause resource replacement
- **I9001** `Instance1` (AWS::EC2::Instance) → `Properties.NetworkInterfaces` L30 in `integration_formats_yaml`
  > Property 'NetworkInterfaces' is create-only; updating it will cause resource replacement
- **I9001** `SecurityGroup` (AWS::EC2::SecurityGroup) → `Properties.GroupDescription` L23 in `integration_formats_yaml`
  > Property 'GroupDescription' is create-only; updating it will cause resource replacement
- **I9001** `SecurityGroup` (AWS::EC2::SecurityGroup) → `Properties.VpcId` L22 in `integration_formats_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `Subnet` (AWS::EC2::Subnet) → `Properties.CidrBlock` L17 in `integration_formats_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `Subnet` (AWS::EC2::Subnet) → `Properties.VpcId` L16 in `integration_formats_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `Vpc` (AWS::EC2::VPC) → `Properties.CidrBlock` L11 in `integration_formats_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `CapacityReservation` (AWS::EC2::CapacityReservation) → `Properties.AvailabilityZone` L10 in `integration_getatt-types_yaml`
  > Property 'AvailabilityZone' is create-only; updating it will cause resource replacement
- **I9001** `CapacityReservation` (AWS::EC2::CapacityReservation) → `Properties.InstancePlatform` L13 in `integration_getatt-types_yaml`
  > Property 'InstancePlatform' is create-only; updating it will cause resource replacement
- **I9001** `CapacityReservation` (AWS::EC2::CapacityReservation) → `Properties.InstanceType` L12 in `integration_getatt-types_yaml`
  > Property 'InstanceType' is create-only; updating it will cause resource replacement
- **I9001** `TestTaskDefinitionWithGetAtt` (AWS::ECS::TaskDefinition) → `Properties.ContainerDefinitions` L57 in `integration_getatt-types_yaml`
  > Property 'ContainerDefinitions' is create-only; updating it will cause resource replacement
- **I9001** `TestTaskDefinitionWithGetAtt` (AWS::ECS::TaskDefinition) → `Properties.Cpu` L68 in `integration_getatt-types_yaml`
  > Property 'Cpu' is create-only; updating it will cause resource replacement
- **I9001** `TestTaskDefinitionWithGetAtt` (AWS::ECS::TaskDefinition) → `Properties.ExecutionRoleArn` L69 in `integration_getatt-types_yaml`
  > Property 'ExecutionRoleArn' is create-only; updating it will cause resource replacement
- **I9001** `TestTaskDefinitionWithGetAtt` (AWS::ECS::TaskDefinition) → `Properties.Memory` L70 in `integration_getatt-types_yaml`
  > Property 'Memory' is create-only; updating it will cause resource replacement
- **I9001** `TestTaskDefinitionWithGetAtt` (AWS::ECS::TaskDefinition) → `Properties.NetworkMode` L71 in `integration_getatt-types_yaml`
  > Property 'NetworkMode' is create-only; updating it will cause resource replacement
- **I9001** `TestTaskDefinitionWithGetAtt` (AWS::ECS::TaskDefinition) → `Properties.RequiresCompatibilities` L72 in `integration_getatt-types_yaml`
  > Property 'RequiresCompatibilities' is create-only; updating it will cause resource replacement
- **I9001** `TestTaskDefinitionWithGetAtt` (AWS::ECS::TaskDefinition) → `Properties.TaskRoleArn` L74 in `integration_getatt-types_yaml`
  > Property 'TaskRoleArn' is create-only; updating it will cause resource replacement
- **I9001** `LaunchConfiguration` (AWS::AutoScaling::LaunchConfiguration) → `Properties.AssociatePublicIpAddress` L116 in `integration_ref-types_yaml`
  > Property 'AssociatePublicIpAddress' is create-only; updating it will cause resource replacement
- **I9001** `LaunchConfiguration` (AWS::AutoScaling::LaunchConfiguration) → `Properties.ImageId` L114 in `integration_ref-types_yaml`
  > Property 'ImageId' is create-only; updating it will cause resource replacement
- **I9001** `LaunchConfiguration` (AWS::AutoScaling::LaunchConfiguration) → `Properties.InstanceType` L115 in `integration_ref-types_yaml`
  > Property 'InstanceType' is create-only; updating it will cause resource replacement
- **I9001** `LaunchConfiguration` (AWS::AutoScaling::LaunchConfiguration) → `Properties.SecurityGroups` L117 in `integration_ref-types_yaml`
  > Property 'SecurityGroups' is create-only; updating it will cause resource replacement
- **I9001** `LoadBalancer` (AWS::ElasticLoadBalancingV2::LoadBalancer) → `Properties.Scheme` L59 in `integration_ref-types_yaml`
  > Property 'Scheme' is create-only; updating it will cause resource replacement
- **I9001** `LoadBalancer` (AWS::ElasticLoadBalancingV2::LoadBalancer) → `Properties.Type` L58 in `integration_ref-types_yaml`
  > Property 'Type' is create-only; updating it will cause resource replacement
- **I9001** `SecurityGroup1` (AWS::EC2::SecurityGroup) → `Properties.GroupDescription` L49 in `integration_ref-types_yaml`
  > Property 'GroupDescription' is create-only; updating it will cause resource replacement
- **I9001** `SecurityGroup1` (AWS::EC2::SecurityGroup) → `Properties.VpcId` L50 in `integration_ref-types_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `SecurityGroup2` (AWS::EC2::SecurityGroup) → `Properties.GroupDescription` L54 in `integration_ref-types_yaml`
  > Property 'GroupDescription' is create-only; updating it will cause resource replacement
- **I9001** `Subnet1` (AWS::EC2::Subnet) → `Properties.CidrBlock` L39 in `integration_ref-types_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `Subnet1` (AWS::EC2::Subnet) → `Properties.VpcId` L40 in `integration_ref-types_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `Subnet2` (AWS::EC2::Subnet) → `Properties.CidrBlock` L44 in `integration_ref-types_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `Subnet2` (AWS::EC2::Subnet) → `Properties.VpcId` L45 in `integration_ref-types_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `TaskDefinitionWithRefToParameter` (AWS::ECS::TaskDefinition) → `Properties.ContainerDefinitions` L93 in `integration_ref-types_yaml`
  > Property 'ContainerDefinitions' is create-only; updating it will cause resource replacement
- **I9001** `TaskDefinitionWithRefToParameter` (AWS::ECS::TaskDefinition) → `Properties.Cpu` L104 in `integration_ref-types_yaml`
  > Property 'Cpu' is create-only; updating it will cause resource replacement
- **I9001** `TaskDefinitionWithRefToParameter` (AWS::ECS::TaskDefinition) → `Properties.ExecutionRoleArn` L105 in `integration_ref-types_yaml`
  > Property 'ExecutionRoleArn' is create-only; updating it will cause resource replacement
- **I9001** `TaskDefinitionWithRefToParameter` (AWS::ECS::TaskDefinition) → `Properties.Memory` L106 in `integration_ref-types_yaml`
  > Property 'Memory' is create-only; updating it will cause resource replacement
- **I9001** `TaskDefinitionWithRefToParameter` (AWS::ECS::TaskDefinition) → `Properties.NetworkMode` L107 in `integration_ref-types_yaml`
  > Property 'NetworkMode' is create-only; updating it will cause resource replacement
- **I9001** `TaskDefinitionWithRefToParameter` (AWS::ECS::TaskDefinition) → `Properties.RequiresCompatibilities` L108 in `integration_ref-types_yaml`
  > Property 'RequiresCompatibilities' is create-only; updating it will cause resource replacement
- **I9001** `TaskDefinitionWithRefToParameter` (AWS::ECS::TaskDefinition) → `Properties.TaskRoleArn` L110 in `integration_ref-types_yaml`
  > Property 'TaskRoleArn' is create-only; updating it will cause resource replacement
- **I9001** `TaskDefinitionWithRefToResource` (AWS::ECS::TaskDefinition) → `Properties.ContainerDefinitions` L72 in `integration_ref-types_yaml`
  > Property 'ContainerDefinitions' is create-only; updating it will cause resource replacement
- **I9001** `TaskDefinitionWithRefToResource` (AWS::ECS::TaskDefinition) → `Properties.Cpu` L83 in `integration_ref-types_yaml`
  > Property 'Cpu' is create-only; updating it will cause resource replacement
- **I9001** `TaskDefinitionWithRefToResource` (AWS::ECS::TaskDefinition) → `Properties.ExecutionRoleArn` L84 in `integration_ref-types_yaml`
  > Property 'ExecutionRoleArn' is create-only; updating it will cause resource replacement
- **I9001** `TaskDefinitionWithRefToResource` (AWS::ECS::TaskDefinition) → `Properties.Memory` L85 in `integration_ref-types_yaml`
  > Property 'Memory' is create-only; updating it will cause resource replacement
- **I9001** `TaskDefinitionWithRefToResource` (AWS::ECS::TaskDefinition) → `Properties.NetworkMode` L86 in `integration_ref-types_yaml`
  > Property 'NetworkMode' is create-only; updating it will cause resource replacement
- **I9001** `TaskDefinitionWithRefToResource` (AWS::ECS::TaskDefinition) → `Properties.RequiresCompatibilities` L87 in `integration_ref-types_yaml`
  > Property 'RequiresCompatibilities' is create-only; updating it will cause resource replacement
- **I9001** `TaskDefinitionWithRefToResource` (AWS::ECS::TaskDefinition) → `Properties.TaskRoleArn` L89 in `integration_ref-types_yaml`
  > Property 'TaskRoleArn' is create-only; updating it will cause resource replacement
- **I9001** `Vpc` (AWS::EC2::VPC) → `Properties.CidrBlock` L35 in `integration_ref-types_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `MyInstance` (AWS::EC2::Instance) → `Properties.ImageId` L94 in `integration_resources-cloudformation-init_yaml`
  > Property 'ImageId' is create-only; updating it will cause resource replacement
- **I9001** `DeniedPolicies` (AWS::IAM::ManagedPolicy) → `Properties.Description` L119 in `issues_sam_w_conditions_yaml`
  > Property 'Description' is create-only; updating it will cause resource replacement
- **I9001** `DeniedPolicies` (AWS::IAM::ManagedPolicy) → `Properties.ManagedPolicyName` L118 in `issues_sam_w_conditions_yaml`
  > Property 'ManagedPolicyName' is create-only; updating it will cause resource replacement
- **I9001** `DeniedPolicies` (AWS::IAM::ManagedPolicy) → `Properties.Path` L120 in `issues_sam_w_conditions_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement
- **I9001** `DmdEventsDeadLetterQueue` (AWS::SQS::Queue) → `Properties.FifoQueue` L345 in `issues_sam_w_conditions_yaml`
  > Property 'FifoQueue' is create-only; updating it will cause resource replacement
- **I9001** `DmdEventsDeadLetterQueue` (AWS::SQS::Queue) → `Properties.QueueName` L343 in `issues_sam_w_conditions_yaml`
  > Property 'QueueName' is create-only; updating it will cause resource replacement
- **I9001** `DmdEventsQueue` (AWS::SQS::Queue) → `Properties.FifoQueue` L334 in `issues_sam_w_conditions_yaml`
  > Property 'FifoQueue' is create-only; updating it will cause resource replacement
- **I9001** `DmdEventsQueue` (AWS::SQS::Queue) → `Properties.QueueName` L332 in `issues_sam_w_conditions_yaml`
  > Property 'QueueName' is create-only; updating it will cause resource replacement
- **I9001** `DmdEventsSubscription` (AWS::SNS::Subscription) → `Properties.Endpoint` L391 in `issues_sam_w_conditions_yaml`
  > Property 'Endpoint' is create-only; updating it will cause resource replacement
- **I9001** `DmdEventsSubscription` (AWS::SNS::Subscription) → `Properties.Protocol` L390 in `issues_sam_w_conditions_yaml`
  > Property 'Protocol' is create-only; updating it will cause resource replacement
- **I9001** `DmdEventsSubscription` (AWS::SNS::Subscription) → `Properties.Region` L392 in `issues_sam_w_conditions_yaml`
  > Property 'Region' is conditionally create-only; updating it may cause resource replacement
- **I9001** `DmdEventsSubscription` (AWS::SNS::Subscription) → `Properties.TopicArn` L393 in `issues_sam_w_conditions_yaml`
  > Property 'TopicArn' is create-only; updating it will cause resource replacement
- **I9001** `LogMonitoringPolicy` (AWS::IAM::ManagedPolicy) → `Properties.Description` L139 in `issues_sam_w_conditions_yaml`
  > Property 'Description' is create-only; updating it will cause resource replacement
- **I9001** `LogMonitoringPolicy` (AWS::IAM::ManagedPolicy) → `Properties.ManagedPolicyName` L138 in `issues_sam_w_conditions_yaml`
  > Property 'ManagedPolicyName' is create-only; updating it will cause resource replacement
- **I9001** `LogMonitoringPolicy` (AWS::IAM::ManagedPolicy) → `Properties.Path` L140 in `issues_sam_w_conditions_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement
- **I9001** `TenantInfoReadPolicy` (AWS::IAM::ManagedPolicy) → `Properties.Description` L154 in `issues_sam_w_conditions_yaml`
  > Property 'Description' is create-only; updating it will cause resource replacement
- **I9001** `VmdEventsDeadLetterQueue` (AWS::SQS::Queue) → `Properties.FifoQueue` L220 in `issues_sam_w_conditions_yaml`
  > Property 'FifoQueue' is create-only; updating it will cause resource replacement
- **I9001** `VmdEventsDeadLetterQueue` (AWS::SQS::Queue) → `Properties.QueueName` L218 in `issues_sam_w_conditions_yaml`
  > Property 'QueueName' is create-only; updating it will cause resource replacement
- **I9001** `VmdEventsQueue` (AWS::SQS::Queue) → `Properties.FifoQueue` L209 in `issues_sam_w_conditions_yaml`
  > Property 'FifoQueue' is create-only; updating it will cause resource replacement
- **I9001** `VmdEventsQueue` (AWS::SQS::Queue) → `Properties.QueueName` L207 in `issues_sam_w_conditions_yaml`
  > Property 'QueueName' is create-only; updating it will cause resource replacement
- **I9001** `VmdEventsSubscription` (AWS::SNS::Subscription) → `Properties.Endpoint` L266 in `issues_sam_w_conditions_yaml`
  > Property 'Endpoint' is create-only; updating it will cause resource replacement
- **I9001** `VmdEventsSubscription` (AWS::SNS::Subscription) → `Properties.Protocol` L265 in `issues_sam_w_conditions_yaml`
  > Property 'Protocol' is create-only; updating it will cause resource replacement
- **I9001** `VmdEventsSubscription` (AWS::SNS::Subscription) → `Properties.Region` L267 in `issues_sam_w_conditions_yaml`
  > Property 'Region' is conditionally create-only; updating it may cause resource replacement
- **I9001** `VmdEventsSubscription` (AWS::SNS::Subscription) → `Properties.TopicArn` L268 in `issues_sam_w_conditions_yaml`
  > Property 'TopicArn' is create-only; updating it will cause resource replacement
- **I9001** `PollerEventRuleIamRole` (AWS::IAM::Role) → `Properties.Path` L172 in `public_lambda-poller_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement
- **I9001** `PollerFunctionEventInvokePermission` (AWS::Lambda::Permission) → `Properties.Action` L197 in `public_lambda-poller_yaml`
  > Property 'Action' is create-only; updating it will cause resource replacement
- **I9001** `PollerFunctionEventInvokePermission` (AWS::Lambda::Permission) → `Properties.FunctionName` L198 in `public_lambda-poller_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `PollerFunctionEventInvokePermission` (AWS::Lambda::Permission) → `Properties.Principal` L199 in `public_lambda-poller_yaml`
  > Property 'Principal' is create-only; updating it will cause resource replacement
- **I9001** `PollerFunctionEventInvokePermission` (AWS::Lambda::Permission) → `Properties.SourceArn` L200 in `public_lambda-poller_yaml`
  > Property 'SourceArn' is create-only; updating it will cause resource replacement
- **I9001** `PollerFunctionIamRole` (AWS::IAM::Role) → `Properties.Path` L27 in `public_lambda-poller_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement
- **I9001** `WatchmakerInstance` (AWS::EC2::Instance) → `Properties.BlockDeviceMappings` L1342 in `public_watchmaker_json`
  > Property 'BlockDeviceMappings' is conditionally create-only; updating it may cause resource replacement
- **I9001** `WatchmakerInstance` (AWS::EC2::Instance) → `Properties.ImageId` L1398 in `public_watchmaker_json`
  > Property 'ImageId' is create-only; updating it will cause resource replacement
- **I9001** `WatchmakerInstance` (AWS::EC2::Instance) → `Properties.InstanceType` L1401 in `public_watchmaker_json`
  > Property 'InstanceType' is conditionally create-only; updating it may cause resource replacement
- **I9001** `WatchmakerInstance` (AWS::EC2::Instance) → `Properties.KeyName` L1404 in `public_watchmaker_json`
  > Property 'KeyName' is create-only; updating it will cause resource replacement
- **I9001** `WatchmakerInstance` (AWS::EC2::Instance) → `Properties.NetworkInterfaces` L1407 in `public_watchmaker_json`
  > Property 'NetworkInterfaces' is create-only; updating it will cause resource replacement
- **I9001** `WatchmakerInstance` (AWS::EC2::Instance) → `Properties.UserData` L1451 in `public_watchmaker_json`
  > Property 'UserData' is conditionally create-only; updating it may cause resource replacement
- **I9001** `WatchmakerInstanceLogGroup` (AWS::Logs::LogGroup) → `Properties.LogGroupName` L1690 in `public_watchmaker_json`
  > Property 'LogGroupName' is create-only; updating it will cause resource replacement
- **I9001** `BillingChangeCloudWatchEventRule` (AWS::Events::Rule) → `Properties.Name` L2046 in `quickstart_cis_benchmark_yaml`
  > Property 'Name' is create-only; updating it will cause resource replacement
- **I9001** `BillingChangesCloudWatchAlarm` (AWS::CloudWatch::Alarm) → `Properties.AlarmName` L2202 in `quickstart_cis_benchmark_yaml`
  > Property 'AlarmName' is create-only; updating it will cause resource replacement
- **I9001** `BillingChangesCloudWatchFilter` (AWS::Logs::MetricFilter) → `Properties.LogGroupName` L2187 in `quickstart_cis_benchmark_yaml`
  > Property 'LogGroupName' is create-only; updating it will cause resource replacement
- **I9001** `CloudTrailCloudWatchEventRule` (AWS::Events::Rule) → `Properties.Name` L1985 in `quickstart_cis_benchmark_yaml`
  > Property 'Name' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallEvaluateCloudTrailBucketLambda` (AWS::Lambda::Permission) → `Properties.Action` L1090 in `quickstart_cis_benchmark_yaml`
  > Property 'Action' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallEvaluateCloudTrailBucketLambda` (AWS::Lambda::Permission) → `Properties.FunctionName` L1089 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallEvaluateCloudTrailBucketLambda` (AWS::Lambda::Permission) → `Properties.Principal` L1091 in `quickstart_cis_benchmark_yaml`
  > Property 'Principal' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallEvaluateCloudTrailLambda` (AWS::Lambda::Permission) → `Properties.Action` L974 in `quickstart_cis_benchmark_yaml`
  > Property 'Action' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallEvaluateCloudTrailLambda` (AWS::Lambda::Permission) → `Properties.FunctionName` L973 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallEvaluateCloudTrailLambda` (AWS::Lambda::Permission) → `Properties.Principal` L975 in `quickstart_cis_benchmark_yaml`
  > Property 'Principal' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallEvaluateCloudTrailLogIntegrityLambda` (AWS::Lambda::Permission) → `Properties.Action` L1187 in `quickstart_cis_benchmark_yaml`
  > Property 'Action' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallEvaluateCloudTrailLogIntegrityLambda` (AWS::Lambda::Permission) → `Properties.FunctionName` L1186 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallEvaluateCloudTrailLogIntegrityLambda` (AWS::Lambda::Permission) → `Properties.Principal` L1188 in `quickstart_cis_benchmark_yaml`
  > Property 'Principal' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallEvaluateKeyRotationLambda` (AWS::Lambda::Permission) → `Properties.Action` L1366 in `quickstart_cis_benchmark_yaml`
  > Property 'Action' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallEvaluateKeyRotationLambda` (AWS::Lambda::Permission) → `Properties.FunctionName` L1365 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallEvaluateKeyRotationLambda` (AWS::Lambda::Permission) → `Properties.Principal` L1367 in `quickstart_cis_benchmark_yaml`
  > Property 'Principal' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallEvaluatePolicyPermissionsLambda` (AWS::Lambda::Permission) → `Properties.Action` L768 in `quickstart_cis_benchmark_yaml`
  > Property 'Action' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallEvaluatePolicyPermissionsLambda` (AWS::Lambda::Permission) → `Properties.FunctionName` L767 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallEvaluatePolicyPermissionsLambda` (AWS::Lambda::Permission) → `Properties.Principal` L769 in `quickstart_cis_benchmark_yaml`
  > Property 'Principal' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallEvaluateUserPolicyAssociationLambda` (AWS::Lambda::Permission) → `Properties.Action` L858 in `quickstart_cis_benchmark_yaml`
  > Property 'Action' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallEvaluateUserPolicyAssociationLambda` (AWS::Lambda::Permission) → `Properties.FunctionName` L857 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallEvaluateUserPolicyAssociationLambda` (AWS::Lambda::Permission) → `Properties.Principal` L859 in `quickstart_cis_benchmark_yaml`
  > Property 'Principal' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallInstanceRoleUseLambda` (AWS::Lambda::Permission) → `Properties.Action` L1269 in `quickstart_cis_benchmark_yaml`
  > Property 'Action' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallInstanceRoleUseLambda` (AWS::Lambda::Permission) → `Properties.FunctionName` L1268 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallInstanceRoleUseLambda` (AWS::Lambda::Permission) → `Properties.Principal` L1270 in `quickstart_cis_benchmark_yaml`
  > Property 'Principal' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallMfaForUsersLambda` (AWS::Lambda::Permission) → `Properties.Action` L674 in `quickstart_cis_benchmark_yaml`
  > Property 'Action' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallMfaForUsersLambda` (AWS::Lambda::Permission) → `Properties.FunctionName` L673 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallMfaForUsersLambda` (AWS::Lambda::Permission) → `Properties.Principal` L675 in `quickstart_cis_benchmark_yaml`
  > Property 'Principal' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallVpcDefaultSecurityGroupsLambda` (AWS::Lambda::Permission) → `Properties.Action` L559 in `quickstart_cis_benchmark_yaml`
  > Property 'Action' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallVpcDefaultSecurityGroupsLambda` (AWS::Lambda::Permission) → `Properties.FunctionName` L558 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallVpcDefaultSecurityGroupsLambda` (AWS::Lambda::Permission) → `Properties.Principal` L560 in `quickstart_cis_benchmark_yaml`
  > Property 'Principal' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallVpcFlowLogLambda` (AWS::Lambda::Permission) → `Properties.Action` L489 in `quickstart_cis_benchmark_yaml`
  > Property 'Action' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallVpcFlowLogLambda` (AWS::Lambda::Permission) → `Properties.FunctionName` L488 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallVpcFlowLogLambda` (AWS::Lambda::Permission) → `Properties.Principal` L490 in `quickstart_cis_benchmark_yaml`
  > Property 'Principal' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallVpcPeeringRouteTablesLambda` (AWS::Lambda::Permission) → `Properties.Action` L1558 in `quickstart_cis_benchmark_yaml`
  > Property 'Action' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallVpcPeeringRouteTablesLambda` (AWS::Lambda::Permission) → `Properties.FunctionName` L1557 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigPermissionToCallVpcPeeringRouteTablesLambda` (AWS::Lambda::Permission) → `Properties.Principal` L1559 in `quickstart_cis_benchmark_yaml`
  > Property 'Principal' is create-only; updating it will cause resource replacement
- **I9001** `ConfigRuleForEncryptedVolumes` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L373 in `quickstart_cis_benchmark_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigRuleForEvaluateCloudTrail` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L983 in `quickstart_cis_benchmark_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigRuleForEvaluateCloudTrailBucket` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L1099 in `quickstart_cis_benchmark_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigRuleForEvaluateCloudTrailLogIntegrity` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L1197 in `quickstart_cis_benchmark_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigRuleForEvaluateConfigInAllRegions` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L1481 in `quickstart_cis_benchmark_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigRuleForEvaluateKeyRotations` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L1376 in `quickstart_cis_benchmark_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigRuleForEvaluatePolicyPermissions` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L777 in `quickstart_cis_benchmark_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigRuleForEvaluateRootAccount` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L328 in `quickstart_cis_benchmark_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigRuleForEvaluateUserPolicyAssociations` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L867 in `quickstart_cis_benchmark_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigRuleForIamPasswordPolicy` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L202 in `quickstart_cis_benchmark_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigRuleForInstanceRoleUses` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L1279 in `quickstart_cis_benchmark_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigRuleForMfaForUsers` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L681 in `quickstart_cis_benchmark_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigRuleForRequiredTags` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L342 in `quickstart_cis_benchmark_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigRuleForRestrictedSsh` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L389 in `quickstart_cis_benchmark_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigRuleForUnrestrictedPorts` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L405 in `quickstart_cis_benchmark_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigRuleForVpcDefaultSecurityGroupss` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L569 in `quickstart_cis_benchmark_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigRuleForVpcFlowLogs` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L588 in `quickstart_cis_benchmark_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `ConfigRuleForVpcPeeringRouteTabless` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L1568 in `quickstart_cis_benchmark_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `ConsoleLoginFailureCloudWatchAlarm` (AWS::CloudWatch::Alarm) → `Properties.AlarmName` L1775 in `quickstart_cis_benchmark_yaml`
  > Property 'AlarmName' is create-only; updating it will cause resource replacement
- **I9001** `ConsoleLoginFailureCloudWatchMetric` (AWS::Logs::MetricFilter) → `Properties.LogGroupName` L1761 in `quickstart_cis_benchmark_yaml`
  > Property 'LogGroupName' is create-only; updating it will cause resource replacement
- **I9001** `ConsoleSigninWithoutMFACloudWatchAlarm` (AWS::CloudWatch::Alarm) → `Properties.AlarmName` L1738 in `quickstart_cis_benchmark_yaml`
  > Property 'AlarmName' is create-only; updating it will cause resource replacement
- **I9001** `ConsoleSigninWithoutMfaCloudWatchMetric` (AWS::Logs::MetricFilter) → `Properties.LogGroupName` L1722 in `quickstart_cis_benchmark_yaml`
  > Property 'LogGroupName' is create-only; updating it will cause resource replacement
- **I9001** `DetectConfigChanges` (AWS::Events::Rule) → `Properties.Name` L1938 in `quickstart_cis_benchmark_yaml`
  > Property 'Name' is create-only; updating it will cause resource replacement
- **I9001** `DetectS3BucketPolicyChanges` (AWS::Events::Rule) → `Properties.Name` L1907 in `quickstart_cis_benchmark_yaml`
  > Property 'Name' is create-only; updating it will cause resource replacement
- **I9001** `Ec2TerminationCloudWatchEventRule` (AWS::Events::Rule) → `Properties.Name` L2070 in `quickstart_cis_benchmark_yaml`
  > Property 'Name' is create-only; updating it will cause resource replacement
- **I9001** `EvaluateConfigInAllRegionsFunctionPermission` (AWS::Lambda::Permission) → `Properties.Action` L1473 in `quickstart_cis_benchmark_yaml`
  > Property 'Action' is create-only; updating it will cause resource replacement
- **I9001** `EvaluateConfigInAllRegionsFunctionPermission` (AWS::Lambda::Permission) → `Properties.FunctionName` L1472 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `EvaluateConfigInAllRegionsFunctionPermission` (AWS::Lambda::Permission) → `Properties.Principal` L1474 in `quickstart_cis_benchmark_yaml`
  > Property 'Principal' is create-only; updating it will cause resource replacement
- **I9001** `EvaluateRootAccountFunctionPermission` (AWS::Lambda::Permission) → `Properties.Action` L318 in `quickstart_cis_benchmark_yaml`
  > Property 'Action' is create-only; updating it will cause resource replacement
- **I9001** `EvaluateRootAccountFunctionPermission` (AWS::Lambda::Permission) → `Properties.FunctionName` L317 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `EvaluateRootAccountFunctionPermission` (AWS::Lambda::Permission) → `Properties.Principal` L319 in `quickstart_cis_benchmark_yaml`
  > Property 'Principal' is create-only; updating it will cause resource replacement
- **I9001** `FunctionForEvaluateCloudTrailBucketRule` (AWS::Lambda::Function) → `Properties.FunctionName` L1003 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `FunctionForEvaluateCloudTrailLogIntegrityRule` (AWS::Lambda::Function) → `Properties.FunctionName` L1120 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `FunctionForEvaluateCloudTrailRule` (AWS::Lambda::Function) → `Properties.FunctionName` L890 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `FunctionForEvaluateConfigInAllRegionsRule` (AWS::Lambda::Function) → `Properties.FunctionName` L1398 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `FunctionForEvaluateKeyRotationRule` (AWS::Lambda::Function) → `Properties.FunctionName` L1302 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `FunctionForEvaluatePolicyPermissionsRule` (AWS::Lambda::Function) → `Properties.FunctionName` L703 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `FunctionForEvaluateRootAccountRule` (AWS::Lambda::Function) → `Properties.FunctionName` L231 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `FunctionForEvaluateUserPolicyAssociationRule` (AWS::Lambda::Function) → `Properties.FunctionName` L799 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `FunctionForInstanceRoleUseRule` (AWS::Lambda::Function) → `Properties.FunctionName` L1217 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `FunctionForRoleForMfaOnUsersRule` (AWS::Lambda::Function) → `Properties.FunctionName` L610 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `FunctionForVpcDefaultSecurityGroupsRule` (AWS::Lambda::Function) → `Properties.FunctionName` L501 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `FunctionForVpcFlowLogRule` (AWS::Lambda::Function) → `Properties.FunctionName` L425 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `FunctionForVpcPeeringRouteTablesRule` (AWS::Lambda::Function) → `Properties.FunctionName` L1503 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `FunctionToDisableUnusedCredentials` (AWS::Lambda::Function) → `Properties.FunctionName` L2255 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `FunctionToFormatCloudWatchEvent` (AWS::Lambda::Function) → `Properties.FunctionName` L1860 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `FunctiontForEvaluateCisBenchmarkingPreconditions` (AWS::Lambda::Function) → `Properties.FunctionName` L124 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `GetCloudTrailCloudWatchLog` (AWS::Lambda::Function) → `Properties.FunctionName` L1603 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `IAMRootActivityCloudWatchAlarm` (AWS::CloudWatch::Alarm) → `Properties.AlarmName` L1700 in `quickstart_cis_benchmark_yaml`
  > Property 'AlarmName' is create-only; updating it will cause resource replacement
- **I9001** `IAMRootActivityCloudWatchMetric` (AWS::Logs::MetricFilter) → `Properties.LogGroupName` L1685 in `quickstart_cis_benchmark_yaml`
  > Property 'LogGroupName' is create-only; updating it will cause resource replacement
- **I9001** `IamPolicyChangesCloudWatchEventRule` (AWS::Events::Rule) → `Properties.Name` L2008 in `quickstart_cis_benchmark_yaml`
  > Property 'Name' is create-only; updating it will cause resource replacement
- **I9001** `KMSCustomerKeyDeletionCloudWatchAlarm` (AWS::CloudWatch::Alarm) → `Properties.AlarmName` L1812 in `quickstart_cis_benchmark_yaml`
  > Property 'AlarmName' is create-only; updating it will cause resource replacement
- **I9001** `KMSCustomerKeyDeletionCloudWatchMetric` (AWS::Logs::MetricFilter) → `Properties.LogGroupName` L1798 in `quickstart_cis_benchmark_yaml`
  > Property 'LogGroupName' is create-only; updating it will cause resource replacement
- **I9001** `KmsKeyUseCloudWatchEventRule` (AWS::Events::Rule) → `Properties.Name` L1963 in `quickstart_cis_benchmark_yaml`
  > Property 'Name' is create-only; updating it will cause resource replacement
- **I9001** `LambdaPermissionForCloudTrailCloudWatchEventRules` (AWS::Lambda::Permission) → `Properties.Action` L1898 in `quickstart_cis_benchmark_yaml`
  > Property 'Action' is create-only; updating it will cause resource replacement
- **I9001** `LambdaPermissionForCloudTrailCloudWatchEventRules` (AWS::Lambda::Permission) → `Properties.FunctionName` L1897 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `LambdaPermissionForCloudTrailCloudWatchEventRules` (AWS::Lambda::Permission) → `Properties.Principal` L1899 in `quickstart_cis_benchmark_yaml`
  > Property 'Principal' is create-only; updating it will cause resource replacement
- **I9001** `LambdaPermissionForDisableUnusedCredentials` (AWS::Lambda::Permission) → `Properties.Action` L2343 in `quickstart_cis_benchmark_yaml`
  > Property 'Action' is create-only; updating it will cause resource replacement
- **I9001** `LambdaPermissionForDisableUnusedCredentials` (AWS::Lambda::Permission) → `Properties.FunctionName` L2342 in `quickstart_cis_benchmark_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `LambdaPermissionForDisableUnusedCredentials` (AWS::Lambda::Permission) → `Properties.Principal` L2344 in `quickstart_cis_benchmark_yaml`
  > Property 'Principal' is create-only; updating it will cause resource replacement
- **I9001** `NetworkAclChangesCloudWatchEventRule` (AWS::Events::Rule) → `Properties.Name` L2121 in `quickstart_cis_benchmark_yaml`
  > Property 'Name' is create-only; updating it will cause resource replacement
- **I9001** `NetworkChangeCloudWatchEventRule` (AWS::Events::Rule) → `Properties.Name` L2151 in `quickstart_cis_benchmark_yaml`
  > Property 'Name' is create-only; updating it will cause resource replacement
- **I9001** `ScheduledRuleForDisableUnusedCredentials` (AWS::Events::Rule) → `Properties.Name` L2349 in `quickstart_cis_benchmark_yaml`
  > Property 'Name' is create-only; updating it will cause resource replacement
- **I9001** `SecurityGroupChangesCloudWatchEventRule` (AWS::Events::Rule) → `Properties.Name` L2093 in `quickstart_cis_benchmark_yaml`
  > Property 'Name' is create-only; updating it will cause resource replacement
- **I9001** `SnsTopicForCloudWatchEvents` (AWS::SNS::Topic) → `Properties.TopicName` L1589 in `quickstart_cis_benchmark_yaml`
  > Property 'TopicName' is create-only; updating it will cause resource replacement
- **I9001** `UnauthorizedAttemptCloudWatchAlarm` (AWS::CloudWatch::Alarm) → `Properties.AlarmName` L1662 in `quickstart_cis_benchmark_yaml`
  > Property 'AlarmName' is create-only; updating it will cause resource replacement
- **I9001** `UnauthorizedAttemptsCloudWatchFilter` (AWS::Logs::MetricFilter) → `Properties.LogGroupName` L1651 in `quickstart_cis_benchmark_yaml`
  > Property 'LogGroupName' is create-only; updating it will cause resource replacement
- **I9001** `rAutoScalingConfigApp` (AWS::AutoScaling::LaunchConfiguration) → `Properties.ImageId` L378 in `quickstart_nist_application_yaml`
  > Property 'ImageId' is create-only; updating it will cause resource replacement
- **I9001** `rAutoScalingConfigApp` (AWS::AutoScaling::LaunchConfiguration) → `Properties.InstanceType` L380 in `quickstart_nist_application_yaml`
  > Property 'InstanceType' is create-only; updating it will cause resource replacement
- **I9001** `rAutoScalingConfigApp` (AWS::AutoScaling::LaunchConfiguration) → `Properties.KeyName` L382 in `quickstart_nist_application_yaml`
  > Property 'KeyName' is create-only; updating it will cause resource replacement
- **I9001** `rAutoScalingConfigApp` (AWS::AutoScaling::LaunchConfiguration) → `Properties.SecurityGroups` L384 in `quickstart_nist_application_yaml`
  > Property 'SecurityGroups' is create-only; updating it will cause resource replacement
- **I9001** `rAutoScalingConfigApp` (AWS::AutoScaling::LaunchConfiguration) → `Properties.UserData` L386 in `quickstart_nist_application_yaml`
  > Property 'UserData' is create-only; updating it will cause resource replacement
- **I9001** `rAutoScalingConfigWeb` (AWS::AutoScaling::LaunchConfiguration) → `Properties.AssociatePublicIpAddress` L509 in `quickstart_nist_application_yaml`
  > Property 'AssociatePublicIpAddress' is create-only; updating it will cause resource replacement
- **I9001** `rAutoScalingConfigWeb` (AWS::AutoScaling::LaunchConfiguration) → `Properties.ImageId` L510 in `quickstart_nist_application_yaml`
  > Property 'ImageId' is create-only; updating it will cause resource replacement
- **I9001** `rAutoScalingConfigWeb` (AWS::AutoScaling::LaunchConfiguration) → `Properties.InstanceType` L512 in `quickstart_nist_application_yaml`
  > Property 'InstanceType' is create-only; updating it will cause resource replacement
- **I9001** `rAutoScalingConfigWeb` (AWS::AutoScaling::LaunchConfiguration) → `Properties.KeyName` L514 in `quickstart_nist_application_yaml`
  > Property 'KeyName' is create-only; updating it will cause resource replacement
- **I9001** `rAutoScalingConfigWeb` (AWS::AutoScaling::LaunchConfiguration) → `Properties.SecurityGroups` L516 in `quickstart_nist_application_yaml`
  > Property 'SecurityGroups' is create-only; updating it will cause resource replacement
- **I9001** `rAutoScalingConfigWeb` (AWS::AutoScaling::LaunchConfiguration) → `Properties.UserData` L518 in `quickstart_nist_application_yaml`
  > Property 'UserData' is create-only; updating it will cause resource replacement
- **I9001** `rAutoScalingDownApp` (AWS::AutoScaling::ScalingPolicy) → `Properties.AutoScalingGroupName` L563 in `quickstart_nist_application_yaml`
  > Property 'AutoScalingGroupName' is create-only; updating it will cause resource replacement
- **I9001** `rAutoScalingDownWeb` (AWS::AutoScaling::ScalingPolicy) → `Properties.AutoScalingGroupName` L571 in `quickstart_nist_application_yaml`
  > Property 'AutoScalingGroupName' is create-only; updating it will cause resource replacement
- **I9001** `rAutoScalingGroupApp` (AWS::AutoScaling::AutoScalingGroup) → `Properties.LaunchConfigurationName` L584 in `quickstart_nist_application_yaml`
  > Property 'LaunchConfigurationName' is conditionally create-only; updating it may cause resource replacement
- **I9001** `rAutoScalingGroupApp` (AWS::AutoScaling::AutoScalingGroup) → `Properties.VPCZoneIdentifier` L598 in `quickstart_nist_application_yaml`
  > Property 'VPCZoneIdentifier' is conditionally create-only; updating it may cause resource replacement
- **I9001** `rAutoScalingGroupWeb` (AWS::AutoScaling::AutoScalingGroup) → `Properties.LaunchConfigurationName` L610 in `quickstart_nist_application_yaml`
  > Property 'LaunchConfigurationName' is conditionally create-only; updating it may cause resource replacement
- **I9001** `rAutoScalingGroupWeb` (AWS::AutoScaling::AutoScalingGroup) → `Properties.VPCZoneIdentifier` L624 in `quickstart_nist_application_yaml`
  > Property 'VPCZoneIdentifier' is conditionally create-only; updating it may cause resource replacement
- **I9001** `rAutoScalingUpApp` (AWS::AutoScaling::ScalingPolicy) → `Properties.AutoScalingGroupName` L631 in `quickstart_nist_application_yaml`
  > Property 'AutoScalingGroupName' is create-only; updating it will cause resource replacement
- **I9001** `rAutoScalingUpWeb` (AWS::AutoScaling::ScalingPolicy) → `Properties.AutoScalingGroupName` L639 in `quickstart_nist_application_yaml`
  > Property 'AutoScalingGroupName' is create-only; updating it will cause resource replacement
- **I9001** `rELBApp` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.HealthCheck` L734 in `quickstart_nist_application_yaml`
  > Property 'HealthCheck' is conditionally create-only; updating it may cause resource replacement
- **I9001** `rELBApp` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.Scheme` L745 in `quickstart_nist_application_yaml`
  > Property 'Scheme' is create-only; updating it will cause resource replacement
- **I9001** `rELBApp` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.Subnets` L748 in `quickstart_nist_application_yaml`
  > Property 'Subnets' is conditionally create-only; updating it may cause resource replacement
- **I9001** `rELBWeb` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.HealthCheck` L770 in `quickstart_nist_application_yaml`
  > Property 'HealthCheck' is conditionally create-only; updating it may cause resource replacement
- **I9001** `rELBWeb` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.Subnets` L783 in `quickstart_nist_application_yaml`
  > Property 'Subnets' is conditionally create-only; updating it may cause resource replacement
- **I9001** `rPostProcInstance` (AWS::EC2::Instance) → `Properties.ImageId` L800 in `quickstart_nist_application_yaml`
  > Property 'ImageId' is create-only; updating it will cause resource replacement
- **I9001** `rPostProcInstance` (AWS::EC2::Instance) → `Properties.InstanceType` L802 in `quickstart_nist_application_yaml`
  > Property 'InstanceType' is conditionally create-only; updating it may cause resource replacement
- **I9001** `rPostProcInstance` (AWS::EC2::Instance) → `Properties.SecurityGroupIds` L804 in `quickstart_nist_application_yaml`
  > Property 'SecurityGroupIds' is conditionally create-only; updating it may cause resource replacement
- **I9001** `rPostProcInstance` (AWS::EC2::Instance) → `Properties.SubnetId` L806 in `quickstart_nist_application_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rPostProcInstance` (AWS::EC2::Instance) → `Properties.UserData` L811 in `quickstart_nist_application_yaml`
  > Property 'UserData' is conditionally create-only; updating it may cause resource replacement
- **I9001** `rPostProcInstanceProfile` (AWS::IAM::InstanceProfile) → `Properties.Path` L955 in `quickstart_nist_application_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement
- **I9001** `rPostProcInstanceRole` (AWS::IAM::Role) → `Properties.Path` L970 in `quickstart_nist_application_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement
- **I9001** `rRDSInstanceMySQL` (AWS::RDS::DBInstance) → `Properties.BackupRetentionPeriod` L1022 in `quickstart_nist_application_yaml`
  > Property 'BackupRetentionPeriod' is conditionally create-only; updating it may cause resource replacement
- **I9001** `rRDSInstanceMySQL` (AWS::RDS::DBInstance) → `Properties.DBName` L1011 in `quickstart_nist_application_yaml`
  > Property 'DBName' is create-only; updating it will cause resource replacement
- **I9001** `rRDSInstanceMySQL` (AWS::RDS::DBInstance) → `Properties.DBSubnetGroupName` L1013 in `quickstart_nist_application_yaml`
  > Property 'DBSubnetGroupName' is create-only; updating it will cause resource replacement
- **I9001** `rRDSInstanceMySQL` (AWS::RDS::DBInstance) → `Properties.Engine` L1015 in `quickstart_nist_application_yaml`
  > Property 'Engine' is conditionally create-only; updating it may cause resource replacement
- **I9001** `rRDSInstanceMySQL` (AWS::RDS::DBInstance) → `Properties.MasterUsername` L1018 in `quickstart_nist_application_yaml`
  > Property 'MasterUsername' is create-only; updating it will cause resource replacement
- **I9001** `rRDSInstanceMySQL` (AWS::RDS::DBInstance) → `Properties.MultiAZ` L1020 in `quickstart_nist_application_yaml`
  > Property 'MultiAZ' is conditionally create-only; updating it may cause resource replacement
- **I9001** `rRDSInstanceMySQL` (AWS::RDS::DBInstance) → `Properties.StorageEncrypted` L1021 in `quickstart_nist_application_yaml`
  > Property 'StorageEncrypted' is create-only; updating it will cause resource replacement
- **I9001** `rS3AccessLogsPolicy` (AWS::S3::BucketPolicy) → `Properties.Bucket` L1029 in `quickstart_nist_application_yaml`
  > Property 'Bucket' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupApp` (AWS::EC2::SecurityGroup) → `Properties.GroupDescription` L1067 in `quickstart_nist_application_yaml`
  > Property 'GroupDescription' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupApp` (AWS::EC2::SecurityGroup) → `Properties.VpcId` L1089 in `quickstart_nist_application_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupAppInstance` (AWS::EC2::SecurityGroup) → `Properties.GroupDescription` L1094 in `quickstart_nist_application_yaml`
  > Property 'GroupDescription' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupAppInstance` (AWS::EC2::SecurityGroup) → `Properties.VpcId` L1117 in `quickstart_nist_application_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupRDS` (AWS::EC2::SecurityGroup) → `Properties.GroupDescription` L1122 in `quickstart_nist_application_yaml`
  > Property 'GroupDescription' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupRDS` (AWS::EC2::SecurityGroup) → `Properties.VpcId` L1135 in `quickstart_nist_application_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupWeb` (AWS::EC2::SecurityGroup) → `Properties.GroupDescription` L1140 in `quickstart_nist_application_yaml`
  > Property 'GroupDescription' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupWeb` (AWS::EC2::SecurityGroup) → `Properties.VpcId` L1146 in `quickstart_nist_application_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupWebInstance` (AWS::EC2::SecurityGroup) → `Properties.GroupDescription` L1151 in `quickstart_nist_application_yaml`
  > Property 'GroupDescription' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupWebInstance` (AWS::EC2::SecurityGroup) → `Properties.VpcId` L1174 in `quickstart_nist_application_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rWebContentS3Policy` (AWS::S3::BucketPolicy) → `Properties.Bucket` L1200 in `quickstart_nist_application_yaml`
  > Property 'Bucket' is create-only; updating it will cause resource replacement
- **I9001** `rConfigPermissionToCallLambdaAMICompliance` (AWS::Lambda::Permission) → `Properties.Action` L165 in `quickstart_nist_config_rules_yaml`
  > Property 'Action' is create-only; updating it will cause resource replacement
- **I9001** `rConfigPermissionToCallLambdaAMICompliance` (AWS::Lambda::Permission) → `Properties.FunctionName` L166 in `quickstart_nist_config_rules_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `rConfigPermissionToCallLambdaAMICompliance` (AWS::Lambda::Permission) → `Properties.Principal` L170 in `quickstart_nist_config_rules_yaml`
  > Property 'Principal' is create-only; updating it will cause resource replacement
- **I9001** `rConfigPermissionToCallLambdaCloudTrail` (AWS::Lambda::Permission) → `Properties.Action` L174 in `quickstart_nist_config_rules_yaml`
  > Property 'Action' is create-only; updating it will cause resource replacement
- **I9001** `rConfigPermissionToCallLambdaCloudTrail` (AWS::Lambda::Permission) → `Properties.FunctionName` L175 in `quickstart_nist_config_rules_yaml`
  > Property 'FunctionName' is create-only; updating it will cause resource replacement
- **I9001** `rConfigPermissionToCallLambdaCloudTrail` (AWS::Lambda::Permission) → `Properties.Principal` L179 in `quickstart_nist_config_rules_yaml`
  > Property 'Principal' is create-only; updating it will cause resource replacement
- **I9001** `rConfigRuleForAMICompliance` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L185 in `quickstart_nist_config_rules_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `rConfigRuleForCloudTrail` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L205 in `quickstart_nist_config_rules_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `rConfigRuleForRequiredTags` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L223 in `quickstart_nist_config_rules_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `rConfigRuleForSSH` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L238 in `quickstart_nist_config_rules_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `rConfigRuleForUnrestrictedPorts` (AWS::Config::ConfigRule) → `Properties.ConfigRuleName` L251 in `quickstart_nist_config_rules_yaml`
  > Property 'ConfigRuleName' is create-only; updating it will cause resource replacement
- **I9001** `rConfigRulesLambdaProfile` (AWS::IAM::InstanceProfile) → `Properties.Path` L277 in `quickstart_nist_config_rules_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement
- **I9001** `rConfigRulesLambdaRole` (AWS::IAM::Role) → `Properties.Path` L292 in `quickstart_nist_config_rules_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement
- **I9001** `rIAMAdminProfile` (AWS::IAM::InstanceProfile) → `Properties.Path` L59 in `quickstart_nist_iam_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement
- **I9001** `rInstanceOpsProfile` (AWS::IAM::InstanceProfile) → `Properties.Path` L139 in `quickstart_nist_iam_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement
- **I9001** `rReadOnlyAdminProfile` (AWS::IAM::InstanceProfile) → `Properties.Path` L238 in `quickstart_nist_iam_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement
- **I9001** `rSysAdminProfile` (AWS::IAM::InstanceProfile) → `Properties.Path` L314 in `quickstart_nist_iam_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement
- **I9001** `rArchiveLogsBucketPolicy` (AWS::S3::BucketPolicy) → `Properties.Bucket` L63 in `quickstart_nist_logging_yaml`
  > Property 'Bucket' is create-only; updating it will cause resource replacement
- **I9001** `rCloudTrailChange` (AWS::Logs::MetricFilter) → `Properties.LogGroupName` L135 in `quickstart_nist_logging_yaml`
  > Property 'LogGroupName' is create-only; updating it will cause resource replacement
- **I9001** `rCloudTrailChangeAlarm` (AWS::CloudWatch::Alarm) → `Properties.AlarmName` L149 in `quickstart_nist_logging_yaml`
  > Property 'AlarmName' is create-only; updating it will cause resource replacement
- **I9001** `rCloudTrailProfile` (AWS::IAM::InstanceProfile) → `Properties.Path` L182 in `quickstart_nist_logging_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement
- **I9001** `rCloudTrailRole` (AWS::IAM::Role) → `Properties.Path` L196 in `quickstart_nist_logging_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement
- **I9001** `rCloudTrailS3Policy` (AWS::S3::BucketPolicy) → `Properties.Bucket` L234 in `quickstart_nist_logging_yaml`
  > Property 'Bucket' is create-only; updating it will cause resource replacement
- **I9001** `rCloudWatchLogsRole` (AWS::IAM::Role) → `Properties.Path` L334 in `quickstart_nist_logging_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement
- **I9001** `rIAMCreateAccessKey` (AWS::Logs::MetricFilter) → `Properties.LogGroupName` L383 in `quickstart_nist_logging_yaml`
  > Property 'LogGroupName' is create-only; updating it will cause resource replacement
- **I9001** `rIAMCreateAccessKeyAlarm` (AWS::CloudWatch::Alarm) → `Properties.AlarmName` L397 in `quickstart_nist_logging_yaml`
  > Property 'AlarmName' is create-only; updating it will cause resource replacement
- **I9001** `rIAMPolicyChangesAlarm` (AWS::CloudWatch::Alarm) → `Properties.AlarmName` L412 in `quickstart_nist_logging_yaml`
  > Property 'AlarmName' is create-only; updating it will cause resource replacement
- **I9001** `rIAMPolicyChangesMetricFilter` (AWS::Logs::MetricFilter) → `Properties.LogGroupName` L424 in `quickstart_nist_logging_yaml`
  > Property 'LogGroupName' is create-only; updating it will cause resource replacement
- **I9001** `rIAMRootActivity` (AWS::Logs::MetricFilter) → `Properties.LogGroupName` L435 in `quickstart_nist_logging_yaml`
  > Property 'LogGroupName' is create-only; updating it will cause resource replacement
- **I9001** `rNetworkAclChangesAlarm` (AWS::CloudWatch::Alarm) → `Properties.AlarmName` L448 in `quickstart_nist_logging_yaml`
  > Property 'AlarmName' is create-only; updating it will cause resource replacement
- **I9001** `rNetworkAclChangesMetricFilter` (AWS::Logs::MetricFilter) → `Properties.LogGroupName` L463 in `quickstart_nist_logging_yaml`
  > Property 'LogGroupName' is create-only; updating it will cause resource replacement
- **I9001** `rRootActivityAlarm` (AWS::CloudWatch::Alarm) → `Properties.AlarmName` L476 in `quickstart_nist_logging_yaml`
  > Property 'AlarmName' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupChangesAlarm` (AWS::CloudWatch::Alarm) → `Properties.AlarmName` L499 in `quickstart_nist_logging_yaml`
  > Property 'AlarmName' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupChangesMetricFilter` (AWS::Logs::MetricFilter) → `Properties.LogGroupName` L514 in `quickstart_nist_logging_yaml`
  > Property 'LogGroupName' is create-only; updating it will cause resource replacement
- **I9001** `rUnauthorizedAttemptAlarm` (AWS::CloudWatch::Alarm) → `Properties.AlarmName` L527 in `quickstart_nist_logging_yaml`
  > Property 'AlarmName' is create-only; updating it will cause resource replacement
- **I9001** `rUnauthorizedAttempts` (AWS::Logs::MetricFilter) → `Properties.LogGroupName` L539 in `quickstart_nist_logging_yaml`
  > Property 'LogGroupName' is create-only; updating it will cause resource replacement
- **I9001** `AssociaterEIPProdBastion` (AWS::EC2::EIPAssociation) → `Properties.AllocationId` L305 in `quickstart_nist_vpc_management_yaml`
  > Property 'AllocationId' is create-only; updating it will cause resource replacement
- **I9001** `AssociaterEIPProdBastion` (AWS::EC2::EIPAssociation) → `Properties.NetworkInterfaceId` L309 in `quickstart_nist_vpc_management_yaml`
  > Property 'NetworkInterfaceId' is create-only; updating it will cause resource replacement
- **I9001** `rDHCPOptionsAssocMgmt` (AWS::EC2::VPCDHCPOptionsAssociation) → `Properties.DhcpOptionsId` L314 in `quickstart_nist_vpc_management_yaml`
  > Property 'DhcpOptionsId' is create-only; updating it will cause resource replacement
- **I9001** `rDHCPOptionsAssocMgmt` (AWS::EC2::VPCDHCPOptionsAssociation) → `Properties.VpcId` L316 in `quickstart_nist_vpc_management_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rDHCPoptions` (AWS::EC2::DHCPOptions) → `Properties.DomainName` L321 in `quickstart_nist_vpc_management_yaml`
  > Property 'DomainName' is create-only; updating it will cause resource replacement
- **I9001** `rDHCPoptions` (AWS::EC2::DHCPOptions) → `Properties.DomainNameServers` L326 in `quickstart_nist_vpc_management_yaml`
  > Property 'DomainNameServers' is create-only; updating it will cause resource replacement
- **I9001** `rENIProductionBastion` (AWS::EC2::NetworkInterface) → `Properties.SubnetId` L410 in `quickstart_nist_vpc_management_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rGWAttachmentMgmtIGW` (AWS::EC2::VPCGatewayAttachment) → `Properties.VpcId` L421 in `quickstart_nist_vpc_management_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rManagementDMZSubnetA` (AWS::EC2::Subnet) → `Properties.AvailabilityZone` L432 in `quickstart_nist_vpc_management_yaml`
  > Property 'AvailabilityZone' is create-only; updating it will cause resource replacement
- **I9001** `rManagementDMZSubnetA` (AWS::EC2::Subnet) → `Properties.CidrBlock` L434 in `quickstart_nist_vpc_management_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `rManagementDMZSubnetA` (AWS::EC2::Subnet) → `Properties.VpcId` L439 in `quickstart_nist_vpc_management_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rManagementDMZSubnetB` (AWS::EC2::Subnet) → `Properties.AvailabilityZone` L444 in `quickstart_nist_vpc_management_yaml`
  > Property 'AvailabilityZone' is create-only; updating it will cause resource replacement
- **I9001** `rManagementDMZSubnetB` (AWS::EC2::Subnet) → `Properties.CidrBlock` L446 in `quickstart_nist_vpc_management_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `rManagementDMZSubnetB` (AWS::EC2::Subnet) → `Properties.VpcId` L451 in `quickstart_nist_vpc_management_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rManagementPrivateSubnetA` (AWS::EC2::Subnet) → `Properties.AvailabilityZone` L456 in `quickstart_nist_vpc_management_yaml`
  > Property 'AvailabilityZone' is create-only; updating it will cause resource replacement
- **I9001** `rManagementPrivateSubnetA` (AWS::EC2::Subnet) → `Properties.CidrBlock` L458 in `quickstart_nist_vpc_management_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `rManagementPrivateSubnetA` (AWS::EC2::Subnet) → `Properties.VpcId` L463 in `quickstart_nist_vpc_management_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rManagementPrivateSubnetB` (AWS::EC2::Subnet) → `Properties.AvailabilityZone` L468 in `quickstart_nist_vpc_management_yaml`
  > Property 'AvailabilityZone' is create-only; updating it will cause resource replacement
- **I9001** `rManagementPrivateSubnetB` (AWS::EC2::Subnet) → `Properties.CidrBlock` L470 in `quickstart_nist_vpc_management_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `rManagementPrivateSubnetB` (AWS::EC2::Subnet) → `Properties.VpcId` L475 in `quickstart_nist_vpc_management_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rMgmtBastionInstance` (AWS::EC2::Instance) → `Properties.ImageId` L512 in `quickstart_nist_vpc_management_yaml`
  > Property 'ImageId' is create-only; updating it will cause resource replacement
- **I9001** `rMgmtBastionInstance` (AWS::EC2::Instance) → `Properties.InstanceType` L514 in `quickstart_nist_vpc_management_yaml`
  > Property 'InstanceType' is conditionally create-only; updating it may cause resource replacement
- **I9001** `rMgmtBastionInstance` (AWS::EC2::Instance) → `Properties.KeyName` L516 in `quickstart_nist_vpc_management_yaml`
  > Property 'KeyName' is create-only; updating it will cause resource replacement
- **I9001** `rMgmtBastionInstance` (AWS::EC2::Instance) → `Properties.NetworkInterfaces` L518 in `quickstart_nist_vpc_management_yaml`
  > Property 'NetworkInterfaces' is create-only; updating it will cause resource replacement
- **I9001** `rMgmtBastionInstance` (AWS::EC2::Instance) → `Properties.UserData` L525 in `quickstart_nist_vpc_management_yaml`
  > Property 'UserData' is conditionally create-only; updating it may cause resource replacement
- **I9001** `rNATGateway` (AWS::EC2::NatGateway) → `Properties.AllocationId` L549 in `quickstart_nist_vpc_management_yaml`
  > Property 'AllocationId' is create-only; updating it will cause resource replacement
- **I9001** `rNATGateway` (AWS::EC2::NatGateway) → `Properties.SubnetId` L553 in `quickstart_nist_vpc_management_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rPeeringConnectionProduction` (AWS::EC2::VPCPeeringConnection) → `Properties.PeerVpcId` L588 in `quickstart_nist_vpc_management_yaml`
  > Property 'PeerVpcId' is create-only; updating it will cause resource replacement
- **I9001** `rPeeringConnectionProduction` (AWS::EC2::VPCPeeringConnection) → `Properties.VpcId` L593 in `quickstart_nist_vpc_management_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteAssocMgmtDMZA` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.RouteTableId` L598 in `quickstart_nist_vpc_management_yaml`
  > Property 'RouteTableId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteAssocMgmtDMZA` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.SubnetId` L600 in `quickstart_nist_vpc_management_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteAssocMgmtPrivA` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.RouteTableId` L605 in `quickstart_nist_vpc_management_yaml`
  > Property 'RouteTableId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteAssocMgmtPrivA` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.SubnetId` L607 in `quickstart_nist_vpc_management_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteAssocMgmtPrivB` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.RouteTableId` L612 in `quickstart_nist_vpc_management_yaml`
  > Property 'RouteTableId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteAssocMgmtPrivB` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.SubnetId` L614 in `quickstart_nist_vpc_management_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteMgmtIGW` (AWS::EC2::Route) → `Properties.DestinationCidrBlock` L619 in `quickstart_nist_vpc_management_yaml`
  > Property 'DestinationCidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `rRouteMgmtIGW` (AWS::EC2::Route) → `Properties.RouteTableId` L622 in `quickstart_nist_vpc_management_yaml`
  > Property 'RouteTableId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteMgmtProdDMZ` (AWS::EC2::Route) → `Properties.DestinationCidrBlock` L628 in `quickstart_nist_vpc_management_yaml`
  > Property 'DestinationCidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `rRouteMgmtProdDMZ` (AWS::EC2::Route) → `Properties.RouteTableId` L630 in `quickstart_nist_vpc_management_yaml`
  > Property 'RouteTableId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteMgmtProdPrivate` (AWS::EC2::Route) → `Properties.DestinationCidrBlock` L638 in `quickstart_nist_vpc_management_yaml`
  > Property 'DestinationCidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `rRouteMgmtProdPrivate` (AWS::EC2::Route) → `Properties.RouteTableId` L640 in `quickstart_nist_vpc_management_yaml`
  > Property 'RouteTableId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteProdMgmt` (AWS::EC2::Route) → `Properties.DestinationCidrBlock` L648 in `quickstart_nist_vpc_management_yaml`
  > Property 'DestinationCidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `rRouteProdMgmt` (AWS::EC2::Route) → `Properties.RouteTableId` L650 in `quickstart_nist_vpc_management_yaml`
  > Property 'RouteTableId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteProdMgmtPublic` (AWS::EC2::Route) → `Properties.DestinationCidrBlock` L658 in `quickstart_nist_vpc_management_yaml`
  > Property 'DestinationCidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `rRouteProdMgmtPublic` (AWS::EC2::Route) → `Properties.RouteTableId` L660 in `quickstart_nist_vpc_management_yaml`
  > Property 'RouteTableId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteTableMgmtDMZ` (AWS::EC2::RouteTable) → `Properties.VpcId` L670 in `quickstart_nist_vpc_management_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteTableMgmtPrivate` (AWS::EC2::RouteTable) → `Properties.VpcId` L678 in `quickstart_nist_vpc_management_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupBastion` (AWS::EC2::SecurityGroup) → `Properties.GroupDescription` L683 in `quickstart_nist_vpc_management_yaml`
  > Property 'GroupDescription' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupBastion` (AWS::EC2::SecurityGroup) → `Properties.VpcId` L698 in `quickstart_nist_vpc_management_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupPeered` (AWS::EC2::SecurityGroup) → `Properties.GroupDescription` L703 in `quickstart_nist_vpc_management_yaml`
  > Property 'GroupDescription' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupPeered` (AWS::EC2::SecurityGroup) → `Properties.VpcId` L712 in `quickstart_nist_vpc_management_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupSSHFromMgmt` (AWS::EC2::SecurityGroup) → `Properties.GroupDescription` L717 in `quickstart_nist_vpc_management_yaml`
  > Property 'GroupDescription' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupSSHFromMgmt` (AWS::EC2::SecurityGroup) → `Properties.VpcId` L727 in `quickstart_nist_vpc_management_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupVpcNat` (AWS::EC2::SecurityGroup) → `Properties.GroupDescription` L732 in `quickstart_nist_vpc_management_yaml`
  > Property 'GroupDescription' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupVpcNat` (AWS::EC2::SecurityGroup) → `Properties.VpcId` L747 in `quickstart_nist_vpc_management_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rVPCManagement` (AWS::EC2::VPC) → `Properties.CidrBlock` L752 in `quickstart_nist_vpc_management_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `rVPCManagement` (AWS::EC2::VPC) → `Properties.InstanceTenancy` L756 in `quickstart_nist_vpc_management_yaml`
  > Property 'InstanceTenancy' is conditionally create-only; updating it may cause resource replacement
- **I9001** `rrRouteAssocMgmtDMZB` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.RouteTableId` L764 in `quickstart_nist_vpc_management_yaml`
  > Property 'RouteTableId' is create-only; updating it will cause resource replacement
- **I9001** `rrRouteAssocMgmtDMZB` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.SubnetId` L766 in `quickstart_nist_vpc_management_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rAppPrivateSubnetA` (AWS::EC2::Subnet) → `Properties.AvailabilityZone` L180 in `quickstart_nist_vpc_production_yaml`
  > Property 'AvailabilityZone' is create-only; updating it will cause resource replacement
- **I9001** `rAppPrivateSubnetA` (AWS::EC2::Subnet) → `Properties.CidrBlock` L182 in `quickstart_nist_vpc_production_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `rAppPrivateSubnetA` (AWS::EC2::Subnet) → `Properties.VpcId` L190 in `quickstart_nist_vpc_production_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rAppPrivateSubnetAssociationA` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.RouteTableId` L195 in `quickstart_nist_vpc_production_yaml`
  > Property 'RouteTableId' is create-only; updating it will cause resource replacement
- **I9001** `rAppPrivateSubnetAssociationA` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.SubnetId` L197 in `quickstart_nist_vpc_production_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rAppPrivateSubnetAssociationB` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.RouteTableId` L202 in `quickstart_nist_vpc_production_yaml`
  > Property 'RouteTableId' is create-only; updating it will cause resource replacement
- **I9001** `rAppPrivateSubnetAssociationB` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.SubnetId` L204 in `quickstart_nist_vpc_production_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rAppPrivateSubnetB` (AWS::EC2::Subnet) → `Properties.AvailabilityZone` L209 in `quickstart_nist_vpc_production_yaml`
  > Property 'AvailabilityZone' is create-only; updating it will cause resource replacement
- **I9001** `rAppPrivateSubnetB` (AWS::EC2::Subnet) → `Properties.CidrBlock` L211 in `quickstart_nist_vpc_production_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `rAppPrivateSubnetB` (AWS::EC2::Subnet) → `Properties.VpcId` L219 in `quickstart_nist_vpc_production_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rDBPrivateSubnetA` (AWS::EC2::Subnet) → `Properties.AvailabilityZone` L224 in `quickstart_nist_vpc_production_yaml`
  > Property 'AvailabilityZone' is create-only; updating it will cause resource replacement
- **I9001** `rDBPrivateSubnetA` (AWS::EC2::Subnet) → `Properties.CidrBlock` L226 in `quickstart_nist_vpc_production_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `rDBPrivateSubnetA` (AWS::EC2::Subnet) → `Properties.VpcId` L234 in `quickstart_nist_vpc_production_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rDBPrivateSubnetB` (AWS::EC2::Subnet) → `Properties.AvailabilityZone` L239 in `quickstart_nist_vpc_production_yaml`
  > Property 'AvailabilityZone' is create-only; updating it will cause resource replacement
- **I9001** `rDBPrivateSubnetB` (AWS::EC2::Subnet) → `Properties.CidrBlock` L241 in `quickstart_nist_vpc_production_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `rDBPrivateSubnetB` (AWS::EC2::Subnet) → `Properties.VpcId` L249 in `quickstart_nist_vpc_production_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rDHCPOptionsAssocProd` (AWS::EC2::VPCDHCPOptionsAssociation) → `Properties.DhcpOptionsId` L254 in `quickstart_nist_vpc_production_yaml`
  > Property 'DhcpOptionsId' is create-only; updating it will cause resource replacement
- **I9001** `rDHCPOptionsAssocProd` (AWS::EC2::VPCDHCPOptionsAssociation) → `Properties.VpcId` L256 in `quickstart_nist_vpc_production_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rDHCPoptions` (AWS::EC2::DHCPOptions) → `Properties.DomainName` L261 in `quickstart_nist_vpc_production_yaml`
  > Property 'DomainName' is create-only; updating it will cause resource replacement
- **I9001** `rDHCPoptions` (AWS::EC2::DHCPOptions) → `Properties.DomainNameServers` L263 in `quickstart_nist_vpc_production_yaml`
  > Property 'DomainNameServers' is create-only; updating it will cause resource replacement
- **I9001** `rDMZSubnetA` (AWS::EC2::Subnet) → `Properties.AvailabilityZone` L274 in `quickstart_nist_vpc_production_yaml`
  > Property 'AvailabilityZone' is create-only; updating it will cause resource replacement
- **I9001** `rDMZSubnetA` (AWS::EC2::Subnet) → `Properties.CidrBlock` L276 in `quickstart_nist_vpc_production_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `rDMZSubnetA` (AWS::EC2::Subnet) → `Properties.VpcId` L284 in `quickstart_nist_vpc_production_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rDMZSubnetB` (AWS::EC2::Subnet) → `Properties.AvailabilityZone` L289 in `quickstart_nist_vpc_production_yaml`
  > Property 'AvailabilityZone' is create-only; updating it will cause resource replacement
- **I9001** `rDMZSubnetB` (AWS::EC2::Subnet) → `Properties.CidrBlock` L291 in `quickstart_nist_vpc_production_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `rDMZSubnetB` (AWS::EC2::Subnet) → `Properties.VpcId` L299 in `quickstart_nist_vpc_production_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rGWAttachmentProdIGW` (AWS::EC2::VPCGatewayAttachment) → `Properties.VpcId` L312 in `quickstart_nist_vpc_production_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLAssocAppPrivSubnetA` (AWS::EC2::SubnetNetworkAclAssociation) → `Properties.NetworkAclId` L326 in `quickstart_nist_vpc_production_yaml`
  > Property 'NetworkAclId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLAssocAppPrivSubnetA` (AWS::EC2::SubnetNetworkAclAssociation) → `Properties.SubnetId` L328 in `quickstart_nist_vpc_production_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLAssocAppPrivSubnetB` (AWS::EC2::SubnetNetworkAclAssociation) → `Properties.NetworkAclId` L333 in `quickstart_nist_vpc_production_yaml`
  > Property 'NetworkAclId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLAssocAppPrivSubnetB` (AWS::EC2::SubnetNetworkAclAssociation) → `Properties.SubnetId` L335 in `quickstart_nist_vpc_production_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLAssocDBPrivSubnetA` (AWS::EC2::SubnetNetworkAclAssociation) → `Properties.NetworkAclId` L340 in `quickstart_nist_vpc_production_yaml`
  > Property 'NetworkAclId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLAssocDBPrivSubnetA` (AWS::EC2::SubnetNetworkAclAssociation) → `Properties.SubnetId` L342 in `quickstart_nist_vpc_production_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLAssocDBPrivSubnetB` (AWS::EC2::SubnetNetworkAclAssociation) → `Properties.NetworkAclId` L347 in `quickstart_nist_vpc_production_yaml`
  > Property 'NetworkAclId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLAssocDBPrivSubnetB` (AWS::EC2::SubnetNetworkAclAssociation) → `Properties.SubnetId` L349 in `quickstart_nist_vpc_production_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLAssocDMZPubSubnetA` (AWS::EC2::SubnetNetworkAclAssociation) → `Properties.NetworkAclId` L354 in `quickstart_nist_vpc_production_yaml`
  > Property 'NetworkAclId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLAssocDMZPubSubnetA` (AWS::EC2::SubnetNetworkAclAssociation) → `Properties.SubnetId` L356 in `quickstart_nist_vpc_production_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLAssocDMZPubSubnetB` (AWS::EC2::SubnetNetworkAclAssociation) → `Properties.NetworkAclId` L361 in `quickstart_nist_vpc_production_yaml`
  > Property 'NetworkAclId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLAssocDMZPubSubnetB` (AWS::EC2::SubnetNetworkAclAssociation) → `Properties.SubnetId` L363 in `quickstart_nist_vpc_production_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLPrivate` (AWS::EC2::NetworkAcl) → `Properties.VpcId` L368 in `quickstart_nist_vpc_production_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLPublic` (AWS::EC2::NetworkAcl) → `Properties.VpcId` L373 in `quickstart_nist_vpc_production_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowALLEgressPublic` (AWS::EC2::NetworkAclEntry) → `Properties.Egress` L379 in `quickstart_nist_vpc_production_yaml`
  > Property 'Egress' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowALLEgressPublic` (AWS::EC2::NetworkAclEntry) → `Properties.NetworkAclId` L380 in `quickstart_nist_vpc_production_yaml`
  > Property 'NetworkAclId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowALLEgressPublic` (AWS::EC2::NetworkAclEntry) → `Properties.RuleNumber` L387 in `quickstart_nist_vpc_production_yaml`
  > Property 'RuleNumber' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowALLfromPrivEgress` (AWS::EC2::NetworkAclEntry) → `Properties.Egress` L392 in `quickstart_nist_vpc_production_yaml`
  > Property 'Egress' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowALLfromPrivEgress` (AWS::EC2::NetworkAclEntry) → `Properties.NetworkAclId` L393 in `quickstart_nist_vpc_production_yaml`
  > Property 'NetworkAclId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowALLfromPrivEgress` (AWS::EC2::NetworkAclEntry) → `Properties.RuleNumber` L400 in `quickstart_nist_vpc_production_yaml`
  > Property 'RuleNumber' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowAllReturnTCP` (AWS::EC2::NetworkAclEntry) → `Properties.NetworkAclId` L405 in `quickstart_nist_vpc_production_yaml`
  > Property 'NetworkAclId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowAllReturnTCP` (AWS::EC2::NetworkAclEntry) → `Properties.RuleNumber` L412 in `quickstart_nist_vpc_production_yaml`
  > Property 'RuleNumber' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowAllTCPInternal` (AWS::EC2::NetworkAclEntry) → `Properties.NetworkAclId` L418 in `quickstart_nist_vpc_production_yaml`
  > Property 'NetworkAclId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowAllTCPInternal` (AWS::EC2::NetworkAclEntry) → `Properties.RuleNumber` L425 in `quickstart_nist_vpc_production_yaml`
  > Property 'RuleNumber' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowAllTCPInternalEgress` (AWS::EC2::NetworkAclEntry) → `Properties.Egress` L430 in `quickstart_nist_vpc_production_yaml`
  > Property 'Egress' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowAllTCPInternalEgress` (AWS::EC2::NetworkAclEntry) → `Properties.NetworkAclId` L431 in `quickstart_nist_vpc_production_yaml`
  > Property 'NetworkAclId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowAllTCPInternalEgress` (AWS::EC2::NetworkAclEntry) → `Properties.RuleNumber` L438 in `quickstart_nist_vpc_production_yaml`
  > Property 'RuleNumber' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowBastionSSHAccess` (AWS::EC2::NetworkAclEntry) → `Properties.NetworkAclId` L443 in `quickstart_nist_vpc_production_yaml`
  > Property 'NetworkAclId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowBastionSSHAccess` (AWS::EC2::NetworkAclEntry) → `Properties.RuleNumber` L450 in `quickstart_nist_vpc_production_yaml`
  > Property 'RuleNumber' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowEgressReturnTCP` (AWS::EC2::NetworkAclEntry) → `Properties.Egress` L455 in `quickstart_nist_vpc_production_yaml`
  > Property 'Egress' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowEgressReturnTCP` (AWS::EC2::NetworkAclEntry) → `Properties.NetworkAclId` L456 in `quickstart_nist_vpc_production_yaml`
  > Property 'NetworkAclId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowEgressReturnTCP` (AWS::EC2::NetworkAclEntry) → `Properties.RuleNumber` L463 in `quickstart_nist_vpc_production_yaml`
  > Property 'RuleNumber' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowHTTPSPublic` (AWS::EC2::NetworkAclEntry) → `Properties.NetworkAclId` L468 in `quickstart_nist_vpc_production_yaml`
  > Property 'NetworkAclId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowHTTPSPublic` (AWS::EC2::NetworkAclEntry) → `Properties.RuleNumber` L475 in `quickstart_nist_vpc_production_yaml`
  > Property 'RuleNumber' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowHTTPfromProd` (AWS::EC2::NetworkAclEntry) → `Properties.NetworkAclId` L481 in `quickstart_nist_vpc_production_yaml`
  > Property 'NetworkAclId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowHTTPfromProd` (AWS::EC2::NetworkAclEntry) → `Properties.RuleNumber` L488 in `quickstart_nist_vpc_production_yaml`
  > Property 'RuleNumber' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowMgmtAccessSSHtoPrivate` (AWS::EC2::NetworkAclEntry) → `Properties.NetworkAclId` L494 in `quickstart_nist_vpc_production_yaml`
  > Property 'NetworkAclId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowMgmtAccessSSHtoPrivate` (AWS::EC2::NetworkAclEntry) → `Properties.RuleNumber` L501 in `quickstart_nist_vpc_production_yaml`
  > Property 'RuleNumber' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowReturnTCPPriv` (AWS::EC2::NetworkAclEntry) → `Properties.NetworkAclId` L506 in `quickstart_nist_vpc_production_yaml`
  > Property 'NetworkAclId' is create-only; updating it will cause resource replacement
- **I9001** `rNACLRuleAllowReturnTCPPriv` (AWS::EC2::NetworkAclEntry) → `Properties.RuleNumber` L513 in `quickstart_nist_vpc_production_yaml`
  > Property 'RuleNumber' is create-only; updating it will cause resource replacement
- **I9001** `rNATGateway` (AWS::EC2::NatGateway) → `Properties.AllocationId` L519 in `quickstart_nist_vpc_production_yaml`
  > Property 'AllocationId' is create-only; updating it will cause resource replacement
- **I9001** `rNATGateway` (AWS::EC2::NatGateway) → `Properties.SubnetId` L523 in `quickstart_nist_vpc_production_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteAssocDBPrivateA` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.RouteTableId` L557 in `quickstart_nist_vpc_production_yaml`
  > Property 'RouteTableId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteAssocDBPrivateA` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.SubnetId` L559 in `quickstart_nist_vpc_production_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteAssocDBPrivateB` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.RouteTableId` L564 in `quickstart_nist_vpc_production_yaml`
  > Property 'RouteTableId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteAssocDBPrivateB` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.SubnetId` L566 in `quickstart_nist_vpc_production_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteAssocProdDMZA` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.RouteTableId` L571 in `quickstart_nist_vpc_production_yaml`
  > Property 'RouteTableId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteAssocProdDMZA` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.SubnetId` L573 in `quickstart_nist_vpc_production_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteAssocProdDMZB` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.RouteTableId` L578 in `quickstart_nist_vpc_production_yaml`
  > Property 'RouteTableId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteAssocProdDMZB` (AWS::EC2::SubnetRouteTableAssociation) → `Properties.SubnetId` L580 in `quickstart_nist_vpc_production_yaml`
  > Property 'SubnetId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteProdIGW` (AWS::EC2::Route) → `Properties.DestinationCidrBlock` L586 in `quickstart_nist_vpc_production_yaml`
  > Property 'DestinationCidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `rRouteProdIGW` (AWS::EC2::Route) → `Properties.RouteTableId` L589 in `quickstart_nist_vpc_production_yaml`
  > Property 'RouteTableId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteProdPrivateNatGateway` (AWS::EC2::Route) → `Properties.DestinationCidrBlock` L595 in `quickstart_nist_vpc_production_yaml`
  > Property 'DestinationCidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `rRouteProdPrivateNatGateway` (AWS::EC2::Route) → `Properties.RouteTableId` L598 in `quickstart_nist_vpc_production_yaml`
  > Property 'RouteTableId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteTableMain` (AWS::EC2::RouteTable) → `Properties.VpcId` L606 in `quickstart_nist_vpc_production_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rRouteTableProdPrivate` (AWS::EC2::RouteTable) → `Properties.VpcId` L614 in `quickstart_nist_vpc_production_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupMgmtBastion` (AWS::EC2::SecurityGroup) → `Properties.GroupDescription` L619 in `quickstart_nist_vpc_production_yaml`
  > Property 'GroupDescription' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupMgmtBastion` (AWS::EC2::SecurityGroup) → `Properties.VpcId` L632 in `quickstart_nist_vpc_production_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupSSHFromProd` (AWS::EC2::SecurityGroup) → `Properties.GroupDescription` L637 in `quickstart_nist_vpc_production_yaml`
  > Property 'GroupDescription' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupSSHFromProd` (AWS::EC2::SecurityGroup) → `Properties.VpcId` L650 in `quickstart_nist_vpc_production_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupVpcNat` (AWS::EC2::SecurityGroup) → `Properties.GroupDescription` L655 in `quickstart_nist_vpc_production_yaml`
  > Property 'GroupDescription' is create-only; updating it will cause resource replacement
- **I9001** `rSecurityGroupVpcNat` (AWS::EC2::SecurityGroup) → `Properties.VpcId` L673 in `quickstart_nist_vpc_production_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `rVPCProduction` (AWS::EC2::VPC) → `Properties.CidrBlock` L678 in `quickstart_nist_vpc_production_yaml`
  > Property 'CidrBlock' is create-only; updating it will cause resource replacement
- **I9001** `rVPCProduction` (AWS::EC2::VPC) → `Properties.InstanceTenancy` L682 in `quickstart_nist_vpc_production_yaml`
  > Property 'InstanceTenancy' is conditionally create-only; updating it may cause resource replacement
- **I9001** `AnsibleConfigServer` (AWS::EC2::Instance) → `Properties.ImageId` L355 in `quickstart_openshift_yaml`
  > Property 'ImageId' is create-only; updating it will cause resource replacement
- **I9001** `AnsibleConfigServer` (AWS::EC2::Instance) → `Properties.InstanceType` L360 in `quickstart_openshift_yaml`
  > Property 'InstanceType' is conditionally create-only; updating it may cause resource replacement
- **I9001** `AnsibleConfigServer` (AWS::EC2::Instance) → `Properties.KeyName` L362 in `quickstart_openshift_yaml`
  > Property 'KeyName' is create-only; updating it will cause resource replacement
- **I9001** `AnsibleConfigServer` (AWS::EC2::Instance) → `Properties.NetworkInterfaces` L364 in `quickstart_openshift_yaml`
  > Property 'NetworkInterfaces' is create-only; updating it will cause resource replacement
- **I9001** `AnsibleConfigServer` (AWS::EC2::Instance) → `Properties.UserData` L375 in `quickstart_openshift_yaml`
  > Property 'UserData' is conditionally create-only; updating it may cause resource replacement
- **I9001** `ContainerAccessELB` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.HealthCheck` L751 in `quickstart_openshift_yaml`
  > Property 'HealthCheck' is conditionally create-only; updating it may cause resource replacement
- **I9001** `ContainerAccessELB` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.Subnets` L768 in `quickstart_openshift_yaml`
  > Property 'Subnets' is conditionally create-only; updating it may cause resource replacement
- **I9001** `LambdaExecutionRole` (AWS::IAM::Role) → `Properties.Path` L824 in `quickstart_openshift_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftEtcdASG` (AWS::AutoScaling::AutoScalingGroup) → `Properties.LaunchConfigurationName` L846 in `quickstart_openshift_yaml`
  > Property 'LaunchConfigurationName' is conditionally create-only; updating it may cause resource replacement
- **I9001** `OpenShiftEtcdASG` (AWS::AutoScaling::AutoScalingGroup) → `Properties.VPCZoneIdentifier` L855 in `quickstart_openshift_yaml`
  > Property 'VPCZoneIdentifier' is conditionally create-only; updating it may cause resource replacement
- **I9001** `OpenShiftEtcdLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.BlockDeviceMappings` L902 in `quickstart_openshift_yaml`
  > Property 'BlockDeviceMappings' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftEtcdLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.IamInstanceProfile` L906 in `quickstart_openshift_yaml`
  > Property 'IamInstanceProfile' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftEtcdLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.ImageId` L908 in `quickstart_openshift_yaml`
  > Property 'ImageId' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftEtcdLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.InstanceMonitoring` L913 in `quickstart_openshift_yaml`
  > Property 'InstanceMonitoring' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftEtcdLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.InstanceType` L914 in `quickstart_openshift_yaml`
  > Property 'InstanceType' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftEtcdLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.KeyName` L916 in `quickstart_openshift_yaml`
  > Property 'KeyName' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftEtcdLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.SecurityGroups` L918 in `quickstart_openshift_yaml`
  > Property 'SecurityGroups' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftEtcdLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.UserData` L920 in `quickstart_openshift_yaml`
  > Property 'UserData' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftInternalSecurityGroup` (AWS::EC2::SecurityGroup) → `Properties.GroupDescription` L1056 in `quickstart_openshift_yaml`
  > Property 'GroupDescription' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftInternalSecurityGroup` (AWS::EC2::SecurityGroup) → `Properties.VpcId` L1060 in `quickstart_openshift_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftMasterASG` (AWS::AutoScaling::AutoScalingGroup) → `Properties.LaunchConfigurationName` L1068 in `quickstart_openshift_yaml`
  > Property 'LaunchConfigurationName' is conditionally create-only; updating it may cause resource replacement
- **I9001** `OpenShiftMasterASG` (AWS::AutoScaling::AutoScalingGroup) → `Properties.VPCZoneIdentifier` L1079 in `quickstart_openshift_yaml`
  > Property 'VPCZoneIdentifier' is conditionally create-only; updating it may cause resource replacement
- **I9001** `OpenShiftMasterASLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.BlockDeviceMappings` L1127 in `quickstart_openshift_yaml`
  > Property 'BlockDeviceMappings' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftMasterASLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.IamInstanceProfile` L1131 in `quickstart_openshift_yaml`
  > Property 'IamInstanceProfile' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftMasterASLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.ImageId` L1133 in `quickstart_openshift_yaml`
  > Property 'ImageId' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftMasterASLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.InstanceMonitoring` L1138 in `quickstart_openshift_yaml`
  > Property 'InstanceMonitoring' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftMasterASLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.InstanceType` L1139 in `quickstart_openshift_yaml`
  > Property 'InstanceType' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftMasterASLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.KeyName` L1141 in `quickstart_openshift_yaml`
  > Property 'KeyName' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftMasterASLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.SecurityGroups` L1143 in `quickstart_openshift_yaml`
  > Property 'SecurityGroups' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftMasterASLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.UserData` L1145 in `quickstart_openshift_yaml`
  > Property 'UserData' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftMasterELB` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.HealthCheck` L1286 in `quickstart_openshift_yaml`
  > Property 'HealthCheck' is conditionally create-only; updating it may cause resource replacement
- **I9001** `OpenShiftMasterELB` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.Subnets` L1311 in `quickstart_openshift_yaml`
  > Property 'Subnets' is conditionally create-only; updating it may cause resource replacement
- **I9001** `OpenShiftMasterInternalELB` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.HealthCheck` L1321 in `quickstart_openshift_yaml`
  > Property 'HealthCheck' is conditionally create-only; updating it may cause resource replacement
- **I9001** `OpenShiftMasterInternalELB` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.Scheme` L1340 in `quickstart_openshift_yaml`
  > Property 'Scheme' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftMasterInternalELB` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.Subnets` L1343 in `quickstart_openshift_yaml`
  > Property 'Subnets' is conditionally create-only; updating it may cause resource replacement
- **I9001** `OpenShiftNodeASG` (AWS::AutoScaling::AutoScalingGroup) → `Properties.LaunchConfigurationName` L1353 in `quickstart_openshift_yaml`
  > Property 'LaunchConfigurationName' is conditionally create-only; updating it may cause resource replacement
- **I9001** `OpenShiftNodeASG` (AWS::AutoScaling::AutoScalingGroup) → `Properties.VPCZoneIdentifier` L1364 in `quickstart_openshift_yaml`
  > Property 'VPCZoneIdentifier' is conditionally create-only; updating it may cause resource replacement
- **I9001** `OpenShiftNodeInternalELB` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.HealthCheck` L1371 in `quickstart_openshift_yaml`
  > Property 'HealthCheck' is conditionally create-only; updating it may cause resource replacement
- **I9001** `OpenShiftNodeInternalELB` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.Scheme` L1386 in `quickstart_openshift_yaml`
  > Property 'Scheme' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftNodeInternalELB` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.Subnets` L1389 in `quickstart_openshift_yaml`
  > Property 'Subnets' is conditionally create-only; updating it may cause resource replacement
- **I9001** `OpenShiftNodeSecurityGroup` (AWS::EC2::SecurityGroup) → `Properties.GroupDescription` L1396 in `quickstart_openshift_yaml`
  > Property 'GroupDescription' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftNodeSecurityGroup` (AWS::EC2::SecurityGroup) → `Properties.VpcId` L1411 in `quickstart_openshift_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftNodesLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.BlockDeviceMappings` L1456 in `quickstart_openshift_yaml`
  > Property 'BlockDeviceMappings' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftNodesLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.IamInstanceProfile` L1465 in `quickstart_openshift_yaml`
  > Property 'IamInstanceProfile' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftNodesLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.ImageId` L1467 in `quickstart_openshift_yaml`
  > Property 'ImageId' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftNodesLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.InstanceMonitoring` L1472 in `quickstart_openshift_yaml`
  > Property 'InstanceMonitoring' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftNodesLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.InstanceType` L1473 in `quickstart_openshift_yaml`
  > Property 'InstanceType' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftNodesLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.KeyName` L1475 in `quickstart_openshift_yaml`
  > Property 'KeyName' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftNodesLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.SecurityGroups` L1477 in `quickstart_openshift_yaml`
  > Property 'SecurityGroups' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftNodesLaunchConfig` (AWS::AutoScaling::LaunchConfiguration) → `Properties.UserData` L1479 in `quickstart_openshift_yaml`
  > Property 'UserData' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftSecurityGroup` (AWS::EC2::SecurityGroup) → `Properties.GroupDescription` L1638 in `quickstart_openshift_yaml`
  > Property 'GroupDescription' is create-only; updating it will cause resource replacement
- **I9001** `OpenShiftSecurityGroup` (AWS::EC2::SecurityGroup) → `Properties.VpcId` L1653 in `quickstart_openshift_yaml`
  > Property 'VpcId' is create-only; updating it will cause resource replacement
- **I9001** `SetupRole` (AWS::IAM::Role) → `Properties.Path` L1666 in `quickstart_openshift_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement
- **I9001** `SetupRoleProfile` (AWS::IAM::InstanceProfile) → `Properties.Path` L1689 in `quickstart_openshift_yaml`
  > Property 'Path' is create-only; updating it will cause resource replacement

### I9040 - 205 findings

- **I9040** `CloudFrontDistribution` (AWS::CloudFront::Distribution) → `Properties.Tags` L41 in `good_conditions_yaml`
  > Resource 'CloudFrontDistribution' of type 'AWS::CloudFront::Distribution' supports Tags but none are configured
- **I9040** `Topic1` (AWS::SNS::Topic) → `Properties.Tags` L15 in `good_functions_get_stack_output_yaml`
  > Resource 'Topic1' of type 'AWS::SNS::Topic' supports Tags but none are configured
- **I9040** `Topic10` (AWS::SNS::Topic) → `Properties.Tags` L106 in `good_functions_get_stack_output_yaml`
  > Resource 'Topic10' of type 'AWS::SNS::Topic' supports Tags but none are configured
- **I9040** `Topic2` (AWS::SNS::Topic) → `Properties.Tags` L23 in `good_functions_get_stack_output_yaml`
  > Resource 'Topic2' of type 'AWS::SNS::Topic' supports Tags but none are configured
- **I9040** `Topic3` (AWS::SNS::Topic) → `Properties.Tags` L33 in `good_functions_get_stack_output_yaml`
  > Resource 'Topic3' of type 'AWS::SNS::Topic' supports Tags but none are configured
- **I9040** `Topic4` (AWS::SNS::Topic) → `Properties.Tags` L44 in `good_functions_get_stack_output_yaml`
  > Resource 'Topic4' of type 'AWS::SNS::Topic' supports Tags but none are configured
- **I9040** `Topic5` (AWS::SNS::Topic) → `Properties.Tags` L55 in `good_functions_get_stack_output_yaml`
  > Resource 'Topic5' of type 'AWS::SNS::Topic' supports Tags but none are configured
- **I9040** `Topic6` (AWS::SNS::Topic) → `Properties.Tags` L65 in `good_functions_get_stack_output_yaml`
  > Resource 'Topic6' of type 'AWS::SNS::Topic' supports Tags but none are configured
- **I9040** `Topic7` (AWS::SNS::Topic) → `Properties.Tags` L74 in `good_functions_get_stack_output_yaml`
  > Resource 'Topic7' of type 'AWS::SNS::Topic' supports Tags but none are configured
- **I9040** `Topic8` (AWS::SNS::Topic) → `Properties.Tags` L83 in `good_functions_get_stack_output_yaml`
  > Resource 'Topic8' of type 'AWS::SNS::Topic' supports Tags but none are configured
- **I9040** `Topic9` (AWS::SNS::Topic) → `Properties.Tags` L95 in `good_functions_get_stack_output_yaml`
  > Resource 'Topic9' of type 'AWS::SNS::Topic' supports Tags but none are configured
- **I9040** `ElasticIP` (AWS::EC2::EIP) → `Properties.Tags` L119 in `good_generic_yaml`
  > Resource 'ElasticIP' of type 'AWS::EC2::EIP' supports Tags but none are configured
- **I9040** `ElasticLoadBalancer` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.Tags` L123 in `good_generic_yaml`
  > Resource 'ElasticLoadBalancer' of type 'AWS::ElasticLoadBalancing::LoadBalancer' supports Tags but none are configured
- **I9040** `IamPipeline` (AWS::CloudFormation::Stack) → `Properties.Tags` L144 in `good_generic_yaml`
  > Resource 'IamPipeline' of type 'AWS::CloudFormation::Stack' supports Tags but none are configured
- **I9040** `LambdaFunction` (AWS::Lambda::Function) → `Properties.Tags` L162 in `good_generic_yaml`
  > Resource 'LambdaFunction' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `MyEC2Instance` (AWS::EC2::Instance) → `Properties.Tags` L74 in `good_generic_yaml`
  > Resource 'MyEC2Instance' of type 'AWS::EC2::Instance' supports Tags but none are configured
- **I9040** `MyEC2Instance1` (AWS::EC2::Instance) → `Properties.Tags` L94 in `good_generic_yaml`
  > Resource 'MyEC2Instance1' of type 'AWS::EC2::Instance' supports Tags but none are configured
- **I9040** `RootRole` (AWS::IAM::Role) → `Properties.Tags` L35 in `good_generic_yaml`
  > Resource 'RootRole' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `mySnsTopic` (AWS::SNS::Topic) → `Properties.Tags` L90 in `good_generic_yaml`
  > Resource 'mySnsTopic' of type 'AWS::SNS::Topic' supports Tags but none are configured
- **I9040** `IamPipeline` (AWS::CloudFormation::Stack) → `Properties.Tags` L9 in `good_minimal_yaml`
  > Resource 'IamPipeline' of type 'AWS::CloudFormation::Stack' supports Tags but none are configured
- **I9040** `TestPipeline` (AWS::CodePipeline::Pipeline) → `Properties.Tags` L7 in `good_resources_codepipeline_yaml`
  > Resource 'TestPipeline' of type 'AWS::CodePipeline::Pipeline' supports Tags but none are configured
- **I9040** `Function` (AWS::Serverless::Function) → `Properties.Tags` L16 in `good_transform_list_transform_many_yaml`
  > Resource 'Function' of type 'AWS::Serverless::Function' supports Tags but none are configured
- **I9040** `SkillFunction` (AWS::Lambda::Function) → `Properties.Tags` L9 in `good_transform_list_transform_not_sam_yaml`
  > Resource 'SkillFunction' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `SkillFunction` (AWS::Serverless::Function) → `Properties.Tags` L17 in `good_transform_list_transform_yaml`
  > Resource 'SkillFunction' of type 'AWS::Serverless::Function' supports Tags but none are configured
- **I9040** `myApi` (AWS::Serverless::Api) → `Properties.Tags` L23 in `good_transform_serverless_api_yaml`
  > Resource 'myApi' of type 'AWS::Serverless::Api' supports Tags but none are configured
- **I9040** `myFunction` (AWS::Serverless::Function) → `Properties.Tags` L7 in `good_transform_serverless_api_yaml`
  > Resource 'myFunction' of type 'AWS::Serverless::Function' supports Tags but none are configured
- **I9040** `myApi` (AWS::Serverless::Api) → `Properties.Tags` L7 in `good_transform_serverless_function_yaml`
  > Resource 'myApi' of type 'AWS::Serverless::Api' supports Tags but none are configured
- **I9040** `myBucket` (AWS::S3::Bucket) → `Properties.Tags` L73 in `good_transform_serverless_function_yaml`
  > Resource 'myBucket' of type 'AWS::S3::Bucket' supports Tags but none are configured
- **I9040** `myFunction` (AWS::Serverless::Function) → `Properties.Tags` L11 in `good_transform_serverless_function_yaml`
  > Resource 'myFunction' of type 'AWS::Serverless::Function' supports Tags but none are configured
- **I9040** `myFunction` (AWS::Serverless::Function) → `Properties.Tags` L12 in `good_transform_serverless_globals_yaml`
  > Resource 'myFunction' of type 'AWS::Serverless::Function' supports Tags but none are configured
- **I9040** `IgnoredFunction` (AWS::Serverless::Function) → `Properties.Tags` L12 in `good_transform_serverless_ignore_globals_yaml`
  > Resource 'IgnoredFunction' of type 'AWS::Serverless::Function' supports Tags but none are configured
- **I9040** `InheritsGlobalsFunction` (AWS::Serverless::Function) → `Properties.Tags` L26 in `good_transform_serverless_ignore_globals_yaml`
  > Resource 'InheritsGlobalsFunction' of type 'AWS::Serverless::Function' supports Tags but none are configured
- **I9040** `SelectiveIgnoreFunction` (AWS::Serverless::Function) → `Properties.Tags` L20 in `good_transform_serverless_ignore_globals_yaml`
  > Resource 'SelectiveIgnoreFunction' of type 'AWS::Serverless::Function' supports Tags but none are configured
- **I9040** `AppName` (AWS::Serverless::Application) → `Properties.Tags` L20 in `good_transform_yaml`
  > Resource 'AppName' of type 'AWS::Serverless::Application' supports Tags but none are configured
- **I9040** `MyServerlessFunctionLogicalID` (AWS::Serverless::Function) → `Properties.Tags` L7 in `good_transform_yaml`
  > Resource 'MyServerlessFunctionLogicalID' of type 'AWS::Serverless::Function' supports Tags but none are configured
- **I9040** `Subnet` (AWS::EC2::Subnet) → `Properties.Tags` L4 in `integration_availability-zones_yaml`
  > Resource 'Subnet' of type 'AWS::EC2::Subnet' supports Tags but none are configured
- **I9040** `KMS` (AWS::KMS::Key) → `Properties.Tags` L3 in `integration_aws-dynamodb-table_yaml`
  > Resource 'KMS' of type 'AWS::KMS::Key' supports Tags but none are configured
- **I9040** `Table1` (AWS::DynamoDB::Table) → `Properties.Tags` L11 in `integration_aws-dynamodb-table_yaml`
  > Resource 'Table1' of type 'AWS::DynamoDB::Table' supports Tags but none are configured
- **I9040** `Table2` (AWS::DynamoDB::Table) → `Properties.Tags` L30 in `integration_aws-dynamodb-table_yaml`
  > Resource 'Table2' of type 'AWS::DynamoDB::Table' supports Tags but none are configured
- **I9040** `Table3` (AWS::DynamoDB::Table) → `Properties.Tags` L49 in `integration_aws-dynamodb-table_yaml`
  > Resource 'Table3' of type 'AWS::DynamoDB::Table' supports Tags but none are configured
- **I9040** `NetworkInterface` (AWS::EC2::NetworkInterface) → `Properties.Tags` L4 in `integration_aws-ec2-instance_yaml`
  > Resource 'NetworkInterface' of type 'AWS::EC2::NetworkInterface' supports Tags but none are configured
- **I9040** `NetworkInterface` (AWS::EC2::NetworkInterface) → `Properties.Tags` L9 in `integration_aws-ec2-networkinterface_yaml`
  > Resource 'NetworkInterface' of type 'AWS::EC2::NetworkInterface' supports Tags but none are configured
- **I9040** `Subnet1` (AWS::EC2::Subnet) → `Properties.Tags` L7 in `integration_aws-ec2-subnet_yaml`
  > Resource 'Subnet1' of type 'AWS::EC2::Subnet' supports Tags but none are configured
- **I9040** `Subnet2` (AWS::EC2::Subnet) → `Properties.Tags` L13 in `integration_aws-ec2-subnet_yaml`
  > Resource 'Subnet2' of type 'AWS::EC2::Subnet' supports Tags but none are configured
- **I9040** `Subnet3` (AWS::EC2::Subnet) → `Properties.Tags` L17 in `integration_aws-ec2-subnet_yaml`
  > Resource 'Subnet3' of type 'AWS::EC2::Subnet' supports Tags but none are configured
- **I9040** `Subnet4` (AWS::EC2::Subnet) → `Properties.Tags` L22 in `integration_aws-ec2-subnet_yaml`
  > Resource 'Subnet4' of type 'AWS::EC2::Subnet' supports Tags but none are configured
- **I9040** `Subnet5` (AWS::EC2::Subnet) → `Properties.Tags` L28 in `integration_aws-ec2-subnet_yaml`
  > Resource 'Subnet5' of type 'AWS::EC2::Subnet' supports Tags but none are configured
- **I9040** `Function` (AWS::Lambda::Function) → `Properties.Tags` L4 in `integration_aws-lambda-function_yaml`
  > Resource 'Function' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `Role` (AWS::IAM::Role) → `Properties.Tags` L10 in `integration_aws-lambda-function_yaml`
  > Resource 'Role' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `AuroraCluster` (AWS::RDS::DBCluster) → `Properties.Tags` L111 in `integration_cfn-gather_yaml`
  > Resource 'AuroraCluster' of type 'AWS::RDS::DBCluster' supports Tags but none are configured
- **I9040** `AwsvpcTaskDef` (AWS::ECS::TaskDefinition) → `Properties.Tags` L26 in `integration_cfn-gather_yaml`
  > Resource 'AwsvpcTaskDef' of type 'AWS::ECS::TaskDefinition' supports Tags but none are configured
- **I9040** `BadEngineInstance` (AWS::RDS::DBInstance) → `Properties.Tags` L117 in `integration_cfn-gather_yaml`
  > Resource 'BadEngineInstance' of type 'AWS::RDS::DBInstance' supports Tags but none are configured
- **I9040** `FargateService` (AWS::ECS::Service) → `Properties.Tags` L16 in `integration_cfn-gather_yaml`
  > Resource 'FargateService' of type 'AWS::ECS::Service' supports Tags but none are configured
- **I9040** `FifoMapping` (AWS::Lambda::EventSourceMapping) → `Properties.Tags` L104 in `integration_cfn-gather_yaml`
  > Resource 'FifoMapping' of type 'AWS::Lambda::EventSourceMapping' supports Tags but none are configured
- **I9040** `FifoProcessor` (AWS::Lambda::Function) → `Properties.Tags` L93 in `integration_cfn-gather_yaml`
  > Resource 'FifoProcessor' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `FifoQueue` (AWS::SQS::Queue) → `Properties.Tags` L39 in `integration_cfn-gather_yaml`
  > Resource 'FifoQueue' of type 'AWS::SQS::Queue' supports Tags but none are configured
- **I9040** `RestApi` (AWS::ApiGateway::RestApi) → `Properties.Tags` L52 in `integration_cfn-gather_yaml`
  > Resource 'RestApi' of type 'AWS::ApiGateway::RestApi' supports Tags but none are configured
- **I9040** `RestApi2` (AWS::ApiGateway::RestApi) → `Properties.Tags` L73 in `integration_cfn-gather_yaml`
  > Resource 'RestApi2' of type 'AWS::ApiGateway::RestApi' supports Tags but none are configured
- **I9040** `ServiceNoNetConfig` (AWS::ECS::Service) → `Properties.Tags` L34 in `integration_cfn-gather_yaml`
  > Resource 'ServiceNoNetConfig' of type 'AWS::ECS::Service' supports Tags but none are configured
- **I9040** `SqsFifoQueue` (AWS::SQS::Queue) → `Properties.Tags` L88 in `integration_cfn-gather_yaml`
  > Resource 'SqsFifoQueue' of type 'AWS::SQS::Queue' supports Tags but none are configured
- **I9040** `StageBadApi` (AWS::ApiGateway::Stage) → `Properties.Tags` L81 in `integration_cfn-gather_yaml`
  > Resource 'StageBadApi' of type 'AWS::ApiGateway::Stage' supports Tags but none are configured
- **I9040** `StandardDLQ` (AWS::SQS::Queue) → `Properties.Tags` L47 in `integration_cfn-gather_yaml`
  > Resource 'StandardDLQ' of type 'AWS::SQS::Queue' supports Tags but none are configured
- **I9040** `TaskDef` (AWS::ECS::TaskDefinition) → `Properties.Tags` L6 in `integration_cfn-gather_yaml`
  > Resource 'TaskDef' of type 'AWS::ECS::TaskDefinition' supports Tags but none are configured
- **I9040** `KmsKey` (AWS::KMS::Key) → `Properties.Tags` L6 in `integration_custom-resources_yaml`
  > Resource 'KmsKey' of type 'AWS::KMS::Key' supports Tags but none are configured
- **I9040** `Broker` (AWS::AmazonMQ::Broker) → `Properties.Tags` L20 in `integration_dynamic-references_yaml`
  > Resource 'Broker' of type 'AWS::AmazonMQ::Broker' supports Tags but none are configured
- **I9040** `SESEventSourceMapping` (AWS::Lambda::EventSourceMapping) → `Properties.Tags` L6 in `integration_dynamic-references_yaml`
  > Resource 'SESEventSourceMapping' of type 'AWS::Lambda::EventSourceMapping' supports Tags but none are configured
- **I9040** `SESEventSourceMappingBadDynamicReference` (AWS::Lambda::EventSourceMapping) → `Properties.Tags` L13 in `integration_dynamic-references_yaml`
  > Resource 'SESEventSourceMappingBadDynamicReference' of type 'AWS::Lambda::EventSourceMapping' supports Tags but none are configured
- **I9040** `SESEventSourceMappingSpaces` (AWS::Lambda::EventSourceMapping) → `Properties.Tags` L34 in `integration_dynamic-references_yaml`
  > Resource 'SESEventSourceMappingSpaces' of type 'AWS::Lambda::EventSourceMapping' supports Tags but none are configured
- **I9040** `Instance1` (AWS::EC2::Instance) → `Properties.Tags` L27 in `integration_formats_yaml`
  > Resource 'Instance1' of type 'AWS::EC2::Instance' supports Tags but none are configured
- **I9040** `SecurityGroup` (AWS::EC2::SecurityGroup) → `Properties.Tags` L21 in `integration_formats_yaml`
  > Resource 'SecurityGroup' of type 'AWS::EC2::SecurityGroup' supports Tags but none are configured
- **I9040** `Subnet` (AWS::EC2::Subnet) → `Properties.Tags` L15 in `integration_formats_yaml`
  > Resource 'Subnet' of type 'AWS::EC2::Subnet' supports Tags but none are configured
- **I9040** `Vpc` (AWS::EC2::VPC) → `Properties.Tags` L10 in `integration_formats_yaml`
  > Resource 'Vpc' of type 'AWS::EC2::VPC' supports Tags but none are configured
- **I9040** `InvalidMissing` (AWS::SNS::Topic) → `Properties.Tags` L45 in `integration_get-stack-output_yaml`
  > Resource 'InvalidMissing' of type 'AWS::SNS::Topic' supports Tags but none are configured
- **I9040** `InvalidType` (AWS::SNS::Topic) → `Properties.Tags` L52 in `integration_get-stack-output_yaml`
  > Resource 'InvalidType' of type 'AWS::SNS::Topic' supports Tags but none are configured
- **I9040** `ValidIf` (AWS::SNS::Topic) → `Properties.Tags` L34 in `integration_get-stack-output_yaml`
  > Resource 'ValidIf' of type 'AWS::SNS::Topic' supports Tags but none are configured
- **I9040** `ValidJoin` (AWS::SNS::Topic) → `Properties.Tags` L23 in `integration_get-stack-output_yaml`
  > Resource 'ValidJoin' of type 'AWS::SNS::Topic' supports Tags but none are configured
- **I9040** `ValidTopic` (AWS::SNS::Topic) → `Properties.Tags` L15 in `integration_get-stack-output_yaml`
  > Resource 'ValidTopic' of type 'AWS::SNS::Topic' supports Tags but none are configured
- **I9040** `DocDBCluster` (AWS::DocDB::DBCluster) → `Properties.Tags` L23 in `integration_getatt-types_yaml`
  > Resource 'DocDBCluster' of type 'AWS::DocDB::DBCluster' supports Tags but none are configured
- **I9040** `SsmParameter` (AWS::SSM::Parameter) → `Properties.Tags` L16 in `integration_getatt-types_yaml`
  > Resource 'SsmParameter' of type 'AWS::SSM::Parameter' supports Tags but none are configured
- **I9040** `TestCluster` (AWS::ECS::Cluster) → `Properties.Tags` L25 in `integration_getatt-types_yaml`
  > Resource 'TestCluster' of type 'AWS::ECS::Cluster' supports Tags but none are configured
- **I9040** `TestFargateExecutionRole` (AWS::IAM::Role) → `Properties.Tags` L29 in `integration_getatt-types_yaml`
  > Resource 'TestFargateExecutionRole' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `TestFargateTaskRole` (AWS::IAM::Role) → `Properties.Tags` L42 in `integration_getatt-types_yaml`
  > Resource 'TestFargateTaskRole' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `TestLogGroup` (AWS::Logs::LogGroup) → `Properties.Tags` L50 in `integration_getatt-types_yaml`
  > Resource 'TestLogGroup' of type 'AWS::Logs::LogGroup' supports Tags but none are configured
- **I9040** `TestTaskDefinitionWithGetAtt` (AWS::ECS::TaskDefinition) → `Properties.Tags` L56 in `integration_getatt-types_yaml`
  > Resource 'TestTaskDefinitionWithGetAtt' of type 'AWS::ECS::TaskDefinition' supports Tags but none are configured
- **I9040** `CloudFront2` (AWS::CloudFront::Distribution) → `Properties.Tags` L42 in `integration_ref-no-value_yaml`
  > Resource 'CloudFront2' of type 'AWS::CloudFront::Distribution' supports Tags but none are configured
- **I9040** `IamRole3` (AWS::IAM::Role) → `Properties.Tags` L31 in `integration_ref-no-value_yaml`
  > Resource 'IamRole3' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `Cluster` (AWS::ECS::Cluster) → `Properties.Tags` L7 in `integration_ref-types_yaml`
  > Resource 'Cluster' of type 'AWS::ECS::Cluster' supports Tags but none are configured
- **I9040** `FargateExecutionRole` (AWS::IAM::Role) → `Properties.Tags` L11 in `integration_ref-types_yaml`
  > Resource 'FargateExecutionRole' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `FargateTaskRole` (AWS::IAM::Role) → `Properties.Tags` L24 in `integration_ref-types_yaml`
  > Resource 'FargateTaskRole' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `LoadBalancer` (AWS::ElasticLoadBalancingV2::LoadBalancer) → `Properties.Tags` L57 in `integration_ref-types_yaml`
  > Resource 'LoadBalancer' of type 'AWS::ElasticLoadBalancingV2::LoadBalancer' supports Tags but none are configured
- **I9040** `LogGroup` (AWS::Logs::LogGroup) → `Properties.Tags` L65 in `integration_ref-types_yaml`
  > Resource 'LogGroup' of type 'AWS::Logs::LogGroup' supports Tags but none are configured
- **I9040** `SecurityGroup1` (AWS::EC2::SecurityGroup) → `Properties.Tags` L48 in `integration_ref-types_yaml`
  > Resource 'SecurityGroup1' of type 'AWS::EC2::SecurityGroup' supports Tags but none are configured
- **I9040** `SecurityGroup2` (AWS::EC2::SecurityGroup) → `Properties.Tags` L53 in `integration_ref-types_yaml`
  > Resource 'SecurityGroup2' of type 'AWS::EC2::SecurityGroup' supports Tags but none are configured
- **I9040** `Subnet1` (AWS::EC2::Subnet) → `Properties.Tags` L38 in `integration_ref-types_yaml`
  > Resource 'Subnet1' of type 'AWS::EC2::Subnet' supports Tags but none are configured
- **I9040** `Subnet2` (AWS::EC2::Subnet) → `Properties.Tags` L43 in `integration_ref-types_yaml`
  > Resource 'Subnet2' of type 'AWS::EC2::Subnet' supports Tags but none are configured
- **I9040** `TaskDefinitionWithRefToParameter` (AWS::ECS::TaskDefinition) → `Properties.Tags` L92 in `integration_ref-types_yaml`
  > Resource 'TaskDefinitionWithRefToParameter' of type 'AWS::ECS::TaskDefinition' supports Tags but none are configured
- **I9040** `TaskDefinitionWithRefToResource` (AWS::ECS::TaskDefinition) → `Properties.Tags` L71 in `integration_ref-types_yaml`
  > Resource 'TaskDefinitionWithRefToResource' of type 'AWS::ECS::TaskDefinition' supports Tags but none are configured
- **I9040** `Vpc` (AWS::EC2::VPC) → `Properties.Tags` L34 in `integration_ref-types_yaml`
  > Resource 'Vpc' of type 'AWS::EC2::VPC' supports Tags but none are configured
- **I9040** `MyInstance` (AWS::EC2::Instance) → `Properties.Tags` L93 in `integration_resources-cloudformation-init_yaml`
  > Resource 'MyInstance' of type 'AWS::EC2::Instance' supports Tags but none are configured
- **I9040** `DmdEventsLambda` (AWS::Serverless::Function) → `Properties.Tags` L296 in `issues_sam_w_conditions_yaml`
  > Resource 'DmdEventsLambda' of type 'AWS::Serverless::Function' supports Tags but none are configured
- **I9040** `DmdEventsLambdaErrorsGreaterThanZeroAlarm` (AWS::CloudWatch::Alarm) → `Properties.Tags` L399 in `issues_sam_w_conditions_yaml`
  > Resource 'DmdEventsLambdaErrorsGreaterThanZeroAlarm' of type 'AWS::CloudWatch::Alarm' supports Tags but none are configured
- **I9040** `DmdEventsQueue` (AWS::SQS::Queue) → `Properties.Tags` L331 in `issues_sam_w_conditions_yaml`
  > Resource 'DmdEventsQueue' of type 'AWS::SQS::Queue' supports Tags but none are configured
- **I9040** `VmdEventsLambda` (AWS::Serverless::Function) → `Properties.Tags` L171 in `issues_sam_w_conditions_yaml`
  > Resource 'VmdEventsLambda' of type 'AWS::Serverless::Function' supports Tags but none are configured
- **I9040** `VmdEventsLambdaErrorsGreaterThanZeroAlarm` (AWS::CloudWatch::Alarm) → `Properties.Tags` L274 in `issues_sam_w_conditions_yaml`
  > Resource 'VmdEventsLambdaErrorsGreaterThanZeroAlarm' of type 'AWS::CloudWatch::Alarm' supports Tags but none are configured
- **I9040** `VmdEventsQueue` (AWS::SQS::Queue) → `Properties.Tags` L206 in `issues_sam_w_conditions_yaml`
  > Resource 'VmdEventsQueue' of type 'AWS::SQS::Queue' supports Tags but none are configured
- **I9040** `PollerEventRule` (AWS::Events::Rule) → `Properties.Tags` L185 in `public_lambda-poller_yaml`
  > Resource 'PollerEventRule' of type 'AWS::Events::Rule' supports Tags but none are configured
- **I9040** `PollerEventRuleIamRole` (AWS::IAM::Role) → `Properties.Tags` L162 in `public_lambda-poller_yaml`
  > Resource 'PollerEventRuleIamRole' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `PollerFunctionIamRole` (AWS::IAM::Role) → `Properties.Tags` L17 in `public_lambda-poller_yaml`
  > Resource 'PollerFunctionIamRole' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `WatchmakerInstanceLogGroup` (AWS::Logs::LogGroup) → `Properties.Tags` L1689 in `public_watchmaker_json`
  > Resource 'WatchmakerInstanceLogGroup' of type 'AWS::Logs::LogGroup' supports Tags but none are configured
- **I9040** `BillingChangeCloudWatchEventRule` (AWS::Events::Rule) → `Properties.Tags` L2045 in `quickstart_cis_benchmark_yaml`
  > Resource 'BillingChangeCloudWatchEventRule' of type 'AWS::Events::Rule' supports Tags but none are configured
- **I9040** `BillingChangesCloudWatchAlarm` (AWS::CloudWatch::Alarm) → `Properties.Tags` L2201 in `quickstart_cis_benchmark_yaml`
  > Resource 'BillingChangesCloudWatchAlarm' of type 'AWS::CloudWatch::Alarm' supports Tags but none are configured
- **I9040** `CloudTrailCloudWatchEventRule` (AWS::Events::Rule) → `Properties.Tags` L1984 in `quickstart_cis_benchmark_yaml`
  > Resource 'CloudTrailCloudWatchEventRule' of type 'AWS::Events::Rule' supports Tags but none are configured
- **I9040** `ConsoleLoginFailureCloudWatchAlarm` (AWS::CloudWatch::Alarm) → `Properties.Tags` L1774 in `quickstart_cis_benchmark_yaml`
  > Resource 'ConsoleLoginFailureCloudWatchAlarm' of type 'AWS::CloudWatch::Alarm' supports Tags but none are configured
- **I9040** `ConsoleSigninWithoutMFACloudWatchAlarm` (AWS::CloudWatch::Alarm) → `Properties.Tags` L1737 in `quickstart_cis_benchmark_yaml`
  > Resource 'ConsoleSigninWithoutMFACloudWatchAlarm' of type 'AWS::CloudWatch::Alarm' supports Tags but none are configured
- **I9040** `DetectConfigChanges` (AWS::Events::Rule) → `Properties.Tags` L1937 in `quickstart_cis_benchmark_yaml`
  > Resource 'DetectConfigChanges' of type 'AWS::Events::Rule' supports Tags but none are configured
- **I9040** `DetectS3BucketPolicyChanges` (AWS::Events::Rule) → `Properties.Tags` L1906 in `quickstart_cis_benchmark_yaml`
  > Resource 'DetectS3BucketPolicyChanges' of type 'AWS::Events::Rule' supports Tags but none are configured
- **I9040** `Ec2TerminationCloudWatchEventRule` (AWS::Events::Rule) → `Properties.Tags` L2069 in `quickstart_cis_benchmark_yaml`
  > Resource 'Ec2TerminationCloudWatchEventRule' of type 'AWS::Events::Rule' supports Tags but none are configured
- **I9040** `FunctionForEvaluateCloudTrailBucketRule` (AWS::Lambda::Function) → `Properties.Tags` L1002 in `quickstart_cis_benchmark_yaml`
  > Resource 'FunctionForEvaluateCloudTrailBucketRule' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `FunctionForEvaluateCloudTrailLogIntegrityRule` (AWS::Lambda::Function) → `Properties.Tags` L1119 in `quickstart_cis_benchmark_yaml`
  > Resource 'FunctionForEvaluateCloudTrailLogIntegrityRule' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `FunctionForEvaluateCloudTrailRule` (AWS::Lambda::Function) → `Properties.Tags` L889 in `quickstart_cis_benchmark_yaml`
  > Resource 'FunctionForEvaluateCloudTrailRule' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `FunctionForEvaluateConfigInAllRegionsRule` (AWS::Lambda::Function) → `Properties.Tags` L1397 in `quickstart_cis_benchmark_yaml`
  > Resource 'FunctionForEvaluateConfigInAllRegionsRule' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `FunctionForEvaluateKeyRotationRule` (AWS::Lambda::Function) → `Properties.Tags` L1301 in `quickstart_cis_benchmark_yaml`
  > Resource 'FunctionForEvaluateKeyRotationRule' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `FunctionForEvaluatePolicyPermissionsRule` (AWS::Lambda::Function) → `Properties.Tags` L702 in `quickstart_cis_benchmark_yaml`
  > Resource 'FunctionForEvaluatePolicyPermissionsRule' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `FunctionForEvaluateRootAccountRule` (AWS::Lambda::Function) → `Properties.Tags` L230 in `quickstart_cis_benchmark_yaml`
  > Resource 'FunctionForEvaluateRootAccountRule' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `FunctionForEvaluateUserPolicyAssociationRule` (AWS::Lambda::Function) → `Properties.Tags` L798 in `quickstart_cis_benchmark_yaml`
  > Resource 'FunctionForEvaluateUserPolicyAssociationRule' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `FunctionForInstanceRoleUseRule` (AWS::Lambda::Function) → `Properties.Tags` L1216 in `quickstart_cis_benchmark_yaml`
  > Resource 'FunctionForInstanceRoleUseRule' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `FunctionForRoleForMfaOnUsersRule` (AWS::Lambda::Function) → `Properties.Tags` L609 in `quickstart_cis_benchmark_yaml`
  > Resource 'FunctionForRoleForMfaOnUsersRule' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `FunctionForVpcDefaultSecurityGroupsRule` (AWS::Lambda::Function) → `Properties.Tags` L500 in `quickstart_cis_benchmark_yaml`
  > Resource 'FunctionForVpcDefaultSecurityGroupsRule' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `FunctionForVpcFlowLogRule` (AWS::Lambda::Function) → `Properties.Tags` L424 in `quickstart_cis_benchmark_yaml`
  > Resource 'FunctionForVpcFlowLogRule' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `FunctionForVpcPeeringRouteTablesRule` (AWS::Lambda::Function) → `Properties.Tags` L1502 in `quickstart_cis_benchmark_yaml`
  > Resource 'FunctionForVpcPeeringRouteTablesRule' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `FunctionToDisableUnusedCredentials` (AWS::Lambda::Function) → `Properties.Tags` L2254 in `quickstart_cis_benchmark_yaml`
  > Resource 'FunctionToDisableUnusedCredentials' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `FunctionToFormatCloudWatchEvent` (AWS::Lambda::Function) → `Properties.Tags` L1859 in `quickstart_cis_benchmark_yaml`
  > Resource 'FunctionToFormatCloudWatchEvent' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `FunctiontForEvaluateCisBenchmarkingPreconditions` (AWS::Lambda::Function) → `Properties.Tags` L123 in `quickstart_cis_benchmark_yaml`
  > Resource 'FunctiontForEvaluateCisBenchmarkingPreconditions' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `GetCloudTrailCloudWatchLog` (AWS::Lambda::Function) → `Properties.Tags` L1602 in `quickstart_cis_benchmark_yaml`
  > Resource 'GetCloudTrailCloudWatchLog' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `IAMRootActivityCloudWatchAlarm` (AWS::CloudWatch::Alarm) → `Properties.Tags` L1699 in `quickstart_cis_benchmark_yaml`
  > Resource 'IAMRootActivityCloudWatchAlarm' of type 'AWS::CloudWatch::Alarm' supports Tags but none are configured
- **I9040** `IamPolicyChangesCloudWatchEventRule` (AWS::Events::Rule) → `Properties.Tags` L2007 in `quickstart_cis_benchmark_yaml`
  > Resource 'IamPolicyChangesCloudWatchEventRule' of type 'AWS::Events::Rule' supports Tags but none are configured
- **I9040** `KMSCustomerKeyDeletionCloudWatchAlarm` (AWS::CloudWatch::Alarm) → `Properties.Tags` L1811 in `quickstart_cis_benchmark_yaml`
  > Resource 'KMSCustomerKeyDeletionCloudWatchAlarm' of type 'AWS::CloudWatch::Alarm' supports Tags but none are configured
- **I9040** `KmsKeyUseCloudWatchEventRule` (AWS::Events::Rule) → `Properties.Tags` L1962 in `quickstart_cis_benchmark_yaml`
  > Resource 'KmsKeyUseCloudWatchEventRule' of type 'AWS::Events::Rule' supports Tags but none are configured
- **I9040** `MasterConfigRole` (AWS::IAM::Role) → `Properties.Tags` L78 in `quickstart_cis_benchmark_yaml`
  > Resource 'MasterConfigRole' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `NetworkAclChangesCloudWatchEventRule` (AWS::Events::Rule) → `Properties.Tags` L2120 in `quickstart_cis_benchmark_yaml`
  > Resource 'NetworkAclChangesCloudWatchEventRule' of type 'AWS::Events::Rule' supports Tags but none are configured
- **I9040** `NetworkChangeCloudWatchEventRule` (AWS::Events::Rule) → `Properties.Tags` L2150 in `quickstart_cis_benchmark_yaml`
  > Resource 'NetworkChangeCloudWatchEventRule' of type 'AWS::Events::Rule' supports Tags but none are configured
- **I9040** `RoleForCloudWatchEvents` (AWS::IAM::Role) → `Properties.Tags` L1831 in `quickstart_cis_benchmark_yaml`
  > Resource 'RoleForCloudWatchEvents' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `RoleForDisableUnusedCredentialsFunction` (AWS::IAM::Role) → `Properties.Tags` L2221 in `quickstart_cis_benchmark_yaml`
  > Resource 'RoleForDisableUnusedCredentialsFunction' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `ScheduledRuleForDisableUnusedCredentials` (AWS::Events::Rule) → `Properties.Tags` L2348 in `quickstart_cis_benchmark_yaml`
  > Resource 'ScheduledRuleForDisableUnusedCredentials' of type 'AWS::Events::Rule' supports Tags but none are configured
- **I9040** `SecurityGroupChangesCloudWatchEventRule` (AWS::Events::Rule) → `Properties.Tags` L2092 in `quickstart_cis_benchmark_yaml`
  > Resource 'SecurityGroupChangesCloudWatchEventRule' of type 'AWS::Events::Rule' supports Tags but none are configured
- **I9040** `SnsTopicForCloudWatchEvents` (AWS::SNS::Topic) → `Properties.Tags` L1588 in `quickstart_cis_benchmark_yaml`
  > Resource 'SnsTopicForCloudWatchEvents' of type 'AWS::SNS::Topic' supports Tags but none are configured
- **I9040** `UnauthorizedAttemptCloudWatchAlarm` (AWS::CloudWatch::Alarm) → `Properties.Tags` L1661 in `quickstart_cis_benchmark_yaml`
  > Resource 'UnauthorizedAttemptCloudWatchAlarm' of type 'AWS::CloudWatch::Alarm' supports Tags but none are configured
- **I9040** `rCWAlarmHighCPUApp` (AWS::CloudWatch::Alarm) → `Properties.Tags` L645 in `quickstart_nist_application_yaml`
  > Resource 'rCWAlarmHighCPUApp' of type 'AWS::CloudWatch::Alarm' supports Tags but none are configured
- **I9040** `rCWAlarmHighCPUWeb` (AWS::CloudWatch::Alarm) → `Properties.Tags` L663 in `quickstart_nist_application_yaml`
  > Resource 'rCWAlarmHighCPUWeb' of type 'AWS::CloudWatch::Alarm' supports Tags but none are configured
- **I9040** `rCWAlarmLowCPUApp` (AWS::CloudWatch::Alarm) → `Properties.Tags` L681 in `quickstart_nist_application_yaml`
  > Resource 'rCWAlarmLowCPUApp' of type 'AWS::CloudWatch::Alarm' supports Tags but none are configured
- **I9040** `rCWAlarmLowCPUWeb` (AWS::CloudWatch::Alarm) → `Properties.Tags` L699 in `quickstart_nist_application_yaml`
  > Resource 'rCWAlarmLowCPUWeb' of type 'AWS::CloudWatch::Alarm' supports Tags but none are configured
- **I9040** `rDBSubnetGroup` (AWS::RDS::DBSubnetGroup) → `Properties.Tags` L716 in `quickstart_nist_application_yaml`
  > Resource 'rDBSubnetGroup' of type 'AWS::RDS::DBSubnetGroup' supports Tags but none are configured
- **I9040** `rPostProcInstanceRole` (AWS::IAM::Role) → `Properties.Tags` L960 in `quickstart_nist_application_yaml`
  > Resource 'rPostProcInstanceRole' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `rRDSInstanceMySQL` (AWS::RDS::DBInstance) → `Properties.Tags` L1006 in `quickstart_nist_application_yaml`
  > Resource 'rRDSInstanceMySQL' of type 'AWS::RDS::DBInstance' supports Tags but none are configured
- **I9040** `rS3ELBAccessLogs` (AWS::S3::Bucket) → `Properties.Tags` L1062 in `quickstart_nist_application_yaml`
  > Resource 'rS3ELBAccessLogs' of type 'AWS::S3::Bucket' supports Tags but none are configured
- **I9040** `rSecurityGroupWeb` (AWS::EC2::SecurityGroup) → `Properties.Tags` L1139 in `quickstart_nist_application_yaml`
  > Resource 'rSecurityGroupWeb' of type 'AWS::EC2::SecurityGroup' supports Tags but none are configured
- **I9040** `rWebContentBucket` (AWS::S3::Bucket) → `Properties.Tags` L1179 in `quickstart_nist_application_yaml`
  > Resource 'rWebContentBucket' of type 'AWS::S3::Bucket' supports Tags but none are configured
- **I9040** `rCloudTrailValidationFunction` (AWS::Lambda::Function) → `Properties.Tags` L99 in `quickstart_nist_config_rules_yaml`
  > Resource 'rCloudTrailValidationFunction' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `rConfigRulesLambdaRole` (AWS::IAM::Role) → `Properties.Tags` L282 in `quickstart_nist_config_rules_yaml`
  > Resource 'rConfigRulesLambdaRole' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `ApplicationTemplate` (AWS::CloudFormation::Stack) → `Properties.Tags` L280 in `quickstart_nist_high_main_yaml`
  > Resource 'ApplicationTemplate' of type 'AWS::CloudFormation::Stack' supports Tags but none are configured
- **I9040** `ConfigRulesTemplate` (AWS::CloudFormation::Stack) → `Properties.Tags` L393 in `quickstart_nist_high_main_yaml`
  > Resource 'ConfigRulesTemplate' of type 'AWS::CloudFormation::Stack' supports Tags but none are configured
- **I9040** `IamTemplate` (AWS::CloudFormation::Stack) → `Properties.Tags` L412 in `quickstart_nist_high_main_yaml`
  > Resource 'IamTemplate' of type 'AWS::CloudFormation::Stack' supports Tags but none are configured
- **I9040** `LoggingTemplate` (AWS::CloudFormation::Stack) → `Properties.Tags` L425 in `quickstart_nist_high_main_yaml`
  > Resource 'LoggingTemplate' of type 'AWS::CloudFormation::Stack' supports Tags but none are configured
- **I9040** `ManagementVpcTemplate` (AWS::CloudFormation::Stack) → `Properties.Tags` L446 in `quickstart_nist_high_main_yaml`
  > Resource 'ManagementVpcTemplate' of type 'AWS::CloudFormation::Stack' supports Tags but none are configured
- **I9040** `ProductionVpcTemplate` (AWS::CloudFormation::Stack) → `Properties.Tags` L527 in `quickstart_nist_high_main_yaml`
  > Resource 'ProductionVpcTemplate' of type 'AWS::CloudFormation::Stack' supports Tags but none are configured
- **I9040** `rIAMAdminRole` (AWS::IAM::Role) → `Properties.Tags` L64 in `quickstart_nist_iam_yaml`
  > Resource 'rIAMAdminRole' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `rInstanceOpsRole` (AWS::IAM::Role) → `Properties.Tags` L144 in `quickstart_nist_iam_yaml`
  > Resource 'rInstanceOpsRole' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `rReadOnlyAdminRole` (AWS::IAM::Role) → `Properties.Tags` L243 in `quickstart_nist_iam_yaml`
  > Resource 'rReadOnlyAdminRole' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `rSysAdminRole` (AWS::IAM::Role) → `Properties.Tags` L319 in `quickstart_nist_iam_yaml`
  > Resource 'rSysAdminRole' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `rArchiveLogsBucket` (AWS::S3::Bucket) → `Properties.Tags` L43 in `quickstart_nist_logging_yaml`
  > Resource 'rArchiveLogsBucket' of type 'AWS::S3::Bucket' supports Tags but none are configured
- **I9040** `rCloudTrailBucket` (AWS::S3::Bucket) → `Properties.Tags` L121 in `quickstart_nist_logging_yaml`
  > Resource 'rCloudTrailBucket' of type 'AWS::S3::Bucket' supports Tags but none are configured
- **I9040** `rCloudTrailChangeAlarm` (AWS::CloudWatch::Alarm) → `Properties.Tags` L144 in `quickstart_nist_logging_yaml`
  > Resource 'rCloudTrailChangeAlarm' of type 'AWS::CloudWatch::Alarm' supports Tags but none are configured
- **I9040** `rCloudTrailLogGroup` (AWS::Logs::LogGroup) → `Properties.Tags` L159 in `quickstart_nist_logging_yaml`
  > Resource 'rCloudTrailLogGroup' of type 'AWS::Logs::LogGroup' supports Tags but none are configured
- **I9040** `rCloudTrailLoggingLocal` (AWS::CloudTrail::Trail) → `Properties.Tags` L164 in `quickstart_nist_logging_yaml`
  > Resource 'rCloudTrailLoggingLocal' of type 'AWS::CloudTrail::Trail' supports Tags but none are configured
- **I9040** `rCloudTrailRole` (AWS::IAM::Role) → `Properties.Tags` L187 in `quickstart_nist_logging_yaml`
  > Resource 'rCloudTrailRole' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `rCloudWatchLogsRole` (AWS::IAM::Role) → `Properties.Tags` L325 in `quickstart_nist_logging_yaml`
  > Resource 'rCloudWatchLogsRole' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `rIAMCreateAccessKeyAlarm` (AWS::CloudWatch::Alarm) → `Properties.Tags` L392 in `quickstart_nist_logging_yaml`
  > Resource 'rIAMCreateAccessKeyAlarm' of type 'AWS::CloudWatch::Alarm' supports Tags but none are configured
- **I9040** `rIAMPolicyChangesAlarm` (AWS::CloudWatch::Alarm) → `Properties.Tags` L408 in `quickstart_nist_logging_yaml`
  > Resource 'rIAMPolicyChangesAlarm' of type 'AWS::CloudWatch::Alarm' supports Tags but none are configured
- **I9040** `rNetworkAclChangesAlarm` (AWS::CloudWatch::Alarm) → `Properties.Tags` L443 in `quickstart_nist_logging_yaml`
  > Resource 'rNetworkAclChangesAlarm' of type 'AWS::CloudWatch::Alarm' supports Tags but none are configured
- **I9040** `rRootActivityAlarm` (AWS::CloudWatch::Alarm) → `Properties.Tags` L472 in `quickstart_nist_logging_yaml`
  > Resource 'rRootActivityAlarm' of type 'AWS::CloudWatch::Alarm' supports Tags but none are configured
- **I9040** `rSecurityAlarmTopic` (AWS::SNS::Topic) → `Properties.Tags` L486 in `quickstart_nist_logging_yaml`
  > Resource 'rSecurityAlarmTopic' of type 'AWS::SNS::Topic' supports Tags but none are configured
- **I9040** `rSecurityGroupChangesAlarm` (AWS::CloudWatch::Alarm) → `Properties.Tags` L494 in `quickstart_nist_logging_yaml`
  > Resource 'rSecurityGroupChangesAlarm' of type 'AWS::CloudWatch::Alarm' supports Tags but none are configured
- **I9040** `rUnauthorizedAttemptAlarm` (AWS::CloudWatch::Alarm) → `Properties.Tags` L523 in `quickstart_nist_logging_yaml`
  > Resource 'rUnauthorizedAttemptAlarm' of type 'AWS::CloudWatch::Alarm' supports Tags but none are configured
- **I9040** `rDeepSecurityInfrastructureTemplate` (AWS::CloudFormation::Stack) → `Properties.Tags` L336 in `quickstart_nist_vpc_management_yaml`
  > Resource 'rDeepSecurityInfrastructureTemplate' of type 'AWS::CloudFormation::Stack' supports Tags but none are configured
- **I9040** `rEIPProdBastion` (AWS::EC2::EIP) → `Properties.Tags` L395 in `quickstart_nist_vpc_management_yaml`
  > Resource 'rEIPProdBastion' of type 'AWS::EC2::EIP' supports Tags but none are configured
- **I9040** `rEIPProdNAT` (AWS::EC2::EIP) → `Properties.Tags` L401 in `quickstart_nist_vpc_management_yaml`
  > Resource 'rEIPProdNAT' of type 'AWS::EC2::EIP' supports Tags but none are configured
- **I9040** `rNATGateway` (AWS::EC2::NatGateway) → `Properties.Tags` L548 in `quickstart_nist_vpc_management_yaml`
  > Resource 'rNATGateway' of type 'AWS::EC2::NatGateway' supports Tags but none are configured
- **I9040** `rNatInstanceTemplate` (AWS::CloudFormation::Stack) → `Properties.Tags` L558 in `quickstart_nist_vpc_management_yaml`
  > Resource 'rNatInstanceTemplate' of type 'AWS::CloudFormation::Stack' supports Tags but none are configured
- **I9040** `rEIPProdNAT` (AWS::EC2::EIP) → `Properties.Tags` L304 in `quickstart_nist_vpc_production_yaml`
  > Resource 'rEIPProdNAT' of type 'AWS::EC2::EIP' supports Tags but none are configured
- **I9040** `rNACLPrivate` (AWS::EC2::NetworkAcl) → `Properties.Tags` L367 in `quickstart_nist_vpc_production_yaml`
  > Resource 'rNACLPrivate' of type 'AWS::EC2::NetworkAcl' supports Tags but none are configured
- **I9040** `rNACLPublic` (AWS::EC2::NetworkAcl) → `Properties.Tags` L372 in `quickstart_nist_vpc_production_yaml`
  > Resource 'rNACLPublic' of type 'AWS::EC2::NetworkAcl' supports Tags but none are configured
- **I9040** `rNATGateway` (AWS::EC2::NatGateway) → `Properties.Tags` L518 in `quickstart_nist_vpc_production_yaml`
  > Resource 'rNATGateway' of type 'AWS::EC2::NatGateway' supports Tags but none are configured
- **I9040** `rNatInstanceTemplate` (AWS::CloudFormation::Stack) → `Properties.Tags` L528 in `quickstart_nist_vpc_production_yaml`
  > Resource 'rNatInstanceTemplate' of type 'AWS::CloudFormation::Stack' supports Tags but none are configured
- **I9040** `OpenShiftStack` (AWS::CloudFormation::Stack) → `Properties.Tags` L185 in `quickstart_openshift_master_yaml`
  > Resource 'OpenShiftStack' of type 'AWS::CloudFormation::Stack' supports Tags but none are configured
- **I9040** `VPCStack` (AWS::CloudFormation::Stack) → `Properties.Tags` L243 in `quickstart_openshift_master_yaml`
  > Resource 'VPCStack' of type 'AWS::CloudFormation::Stack' supports Tags but none are configured
- **I9040** `ContainerAccessELB` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.Tags` L747 in `quickstart_openshift_yaml`
  > Resource 'ContainerAccessELB' of type 'AWS::ElasticLoadBalancing::LoadBalancer' supports Tags but none are configured
- **I9040** `KeyGen` (AWS::Lambda::Function) → `Properties.Tags` L799 in `quickstart_openshift_yaml`
  > Resource 'KeyGen' of type 'AWS::Lambda::Function' supports Tags but none are configured
- **I9040** `LambdaExecutionRole` (AWS::IAM::Role) → `Properties.Tags` L814 in `quickstart_openshift_yaml`
  > Resource 'LambdaExecutionRole' of type 'AWS::IAM::Role' supports Tags but none are configured
- **I9040** `OpenShiftInternalSecurityGroup` (AWS::EC2::SecurityGroup) → `Properties.Tags` L1055 in `quickstart_openshift_yaml`
  > Resource 'OpenShiftInternalSecurityGroup' of type 'AWS::EC2::SecurityGroup' supports Tags but none are configured
- **I9040** `OpenShiftMasterELB` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.Tags` L1282 in `quickstart_openshift_yaml`
  > Resource 'OpenShiftMasterELB' of type 'AWS::ElasticLoadBalancing::LoadBalancer' supports Tags but none are configured
- **I9040** `OpenShiftMasterInternalELB` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.Tags` L1317 in `quickstart_openshift_yaml`
  > Resource 'OpenShiftMasterInternalELB' of type 'AWS::ElasticLoadBalancing::LoadBalancer' supports Tags but none are configured
- **I9040** `OpenShiftNodeInternalELB` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.Tags` L1370 in `quickstart_openshift_yaml`
  > Resource 'OpenShiftNodeInternalELB' of type 'AWS::ElasticLoadBalancing::LoadBalancer' supports Tags but none are configured
- **I9040** `OpenShiftNodeSecurityGroup` (AWS::EC2::SecurityGroup) → `Properties.Tags` L1395 in `quickstart_openshift_yaml`
  > Resource 'OpenShiftNodeSecurityGroup' of type 'AWS::EC2::SecurityGroup' supports Tags but none are configured
- **I9040** `OpenShiftSecurityGroup` (AWS::EC2::SecurityGroup) → `Properties.Tags` L1637 in `quickstart_openshift_yaml`
  > Resource 'OpenShiftSecurityGroup' of type 'AWS::EC2::SecurityGroup' supports Tags but none are configured
- **I9040** `SetupRole` (AWS::IAM::Role) → `Properties.Tags` L1657 in `quickstart_openshift_yaml`
  > Resource 'SetupRole' of type 'AWS::IAM::Role' supports Tags but none are configured

### W9003 - 69 findings

- **W9003** `Instance1` (AWS::EC2::Instance) → `Properties.NetworkInterfaces.0.DeviceIndex` L31 in `integration_formats_yaml`
  > 0 is not of type 'string' - automatically coerced (number to string)
- **W9003** `Instance1` (AWS::EC2::Instance) → `Properties.NetworkInterfaces.1.DeviceIndex` L34 in `integration_formats_yaml`
  > 1 is not of type 'string' - automatically coerced (number to string)
- **W9003** `Instance1` (AWS::EC2::Instance) → `Properties.NetworkInterfaces.2.DeviceIndex` L41 in `integration_formats_yaml`
  > 2 is not of type 'string' - automatically coerced (number to string)
- **W9003** `BillingChangesCloudWatchFilter` (AWS::Logs::MetricFilter) → `Properties.MetricTransformations.0.MetricValue` L2197 in `quickstart_cis_benchmark_yaml`
  > 1 is not of type 'string' - automatically coerced (number to string)
- **W9003** `ConsoleLoginFailureCloudWatchMetric` (AWS::Logs::MetricFilter) → `Properties.MetricTransformations.0.MetricValue` L1770 in `quickstart_cis_benchmark_yaml`
  > 1 is not of type 'string' - automatically coerced (number to string)
- **W9003** `ConsoleSigninWithoutMfaCloudWatchMetric` (AWS::Logs::MetricFilter) → `Properties.MetricTransformations.0.MetricValue` L1733 in `quickstart_cis_benchmark_yaml`
  > 1 is not of type 'string' - automatically coerced (number to string)
- **W9003** `IAMRootActivityCloudWatchMetric` (AWS::Logs::MetricFilter) → `Properties.MetricTransformations.0.MetricValue` L1695 in `quickstart_cis_benchmark_yaml`
  > 1 is not of type 'string' - automatically coerced (number to string)
- **W9003** `KMSCustomerKeyDeletionCloudWatchMetric` (AWS::Logs::MetricFilter) → `Properties.MetricTransformations.0.MetricValue` L1807 in `quickstart_cis_benchmark_yaml`
  > 1 is not of type 'string' - automatically coerced (number to string)
- **W9003** `UnauthorizedAttemptsCloudWatchFilter` (AWS::Logs::MetricFilter) → `Properties.MetricTransformations.0.MetricValue` L1657 in `quickstart_cis_benchmark_yaml`
  > 1 is not of type 'string' - automatically coerced (number to string)
- **W9003** `rAutoScalingConfigWeb` (AWS::AutoScaling::LaunchConfiguration) → `Properties.AssociatePublicIpAddress` L509 in `quickstart_nist_application_yaml`
  > 'True' is not of type 'boolean' - automatically coerced (string to boolean)
- **W9003** `rAutoScalingDownApp` (AWS::AutoScaling::ScalingPolicy) → `Properties.ScalingAdjustment` L566 in `quickstart_nist_application_yaml`
  > '1' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rAutoScalingDownWeb` (AWS::AutoScaling::ScalingPolicy) → `Properties.ScalingAdjustment` L574 in `quickstart_nist_application_yaml`
  > '-1' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rAutoScalingGroupApp` (AWS::AutoScaling::AutoScalingGroup) → `Properties.HealthCheckGracePeriod` L582 in `quickstart_nist_application_yaml`
  > '300' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rAutoScalingGroupApp` (AWS::AutoScaling::AutoScalingGroup) → `Properties.Tags.0.PropagateAtLaunch` L592 in `quickstart_nist_application_yaml`
  > 'true' is not of type 'boolean' - automatically coerced (string to boolean)
- **W9003** `rAutoScalingGroupApp` (AWS::AutoScaling::AutoScalingGroup) → `Properties.Tags.1.PropagateAtLaunch` L595 in `quickstart_nist_application_yaml`
  > 'true' is not of type 'boolean' - automatically coerced (string to boolean)
- **W9003** `rAutoScalingGroupWeb` (AWS::AutoScaling::AutoScalingGroup) → `Properties.HealthCheckGracePeriod` L608 in `quickstart_nist_application_yaml`
  > '300' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rAutoScalingGroupWeb` (AWS::AutoScaling::AutoScalingGroup) → `Properties.Tags.0.PropagateAtLaunch` L618 in `quickstart_nist_application_yaml`
  > 'true' is not of type 'boolean' - automatically coerced (string to boolean)
- **W9003** `rAutoScalingGroupWeb` (AWS::AutoScaling::AutoScalingGroup) → `Properties.Tags.1.PropagateAtLaunch` L621 in `quickstart_nist_application_yaml`
  > 'true' is not of type 'boolean' - automatically coerced (string to boolean)
- **W9003** `rAutoScalingUpApp` (AWS::AutoScaling::ScalingPolicy) → `Properties.ScalingAdjustment` L634 in `quickstart_nist_application_yaml`
  > '-1' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rAutoScalingUpWeb` (AWS::AutoScaling::ScalingPolicy) → `Properties.ScalingAdjustment` L642 in `quickstart_nist_application_yaml`
  > '1' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rCWAlarmHighCPUApp` (AWS::CloudWatch::Alarm) → `Properties.EvaluationPeriods` L655 in `quickstart_nist_application_yaml`
  > '1' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rCWAlarmHighCPUApp` (AWS::CloudWatch::Alarm) → `Properties.Period` L658 in `quickstart_nist_application_yaml`
  > '60' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rCWAlarmHighCPUApp` (AWS::CloudWatch::Alarm) → `Properties.Threshold` L660 in `quickstart_nist_application_yaml`
  > '50' is not of type 'number' - automatically coerced (string to number)
- **W9003** `rCWAlarmHighCPUWeb` (AWS::CloudWatch::Alarm) → `Properties.EvaluationPeriods` L673 in `quickstart_nist_application_yaml`
  > '1' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rCWAlarmHighCPUWeb` (AWS::CloudWatch::Alarm) → `Properties.Period` L676 in `quickstart_nist_application_yaml`
  > '60' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rCWAlarmHighCPUWeb` (AWS::CloudWatch::Alarm) → `Properties.Threshold` L678 in `quickstart_nist_application_yaml`
  > '50' is not of type 'number' - automatically coerced (string to number)
- **W9003** `rCWAlarmLowCPUApp` (AWS::CloudWatch::Alarm) → `Properties.EvaluationPeriods` L690 in `quickstart_nist_application_yaml`
  > '1' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rCWAlarmLowCPUApp` (AWS::CloudWatch::Alarm) → `Properties.Period` L693 in `quickstart_nist_application_yaml`
  > '60' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rCWAlarmLowCPUApp` (AWS::CloudWatch::Alarm) → `Properties.Threshold` L695 in `quickstart_nist_application_yaml`
  > '10' is not of type 'number' - automatically coerced (string to number)
- **W9003** `rCWAlarmLowCPUWeb` (AWS::CloudWatch::Alarm) → `Properties.EvaluationPeriods` L708 in `quickstart_nist_application_yaml`
  > '1' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rCWAlarmLowCPUWeb` (AWS::CloudWatch::Alarm) → `Properties.Period` L711 in `quickstart_nist_application_yaml`
  > '60' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rCWAlarmLowCPUWeb` (AWS::CloudWatch::Alarm) → `Properties.Threshold` L713 in `quickstart_nist_application_yaml`
  > '10' is not of type 'number' - automatically coerced (string to number)
- **W9003** `rELBApp` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.AccessLoggingPolicy.EmitInterval` L729 in `quickstart_nist_application_yaml`
  > '60' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rELBApp` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.AccessLoggingPolicy.Enabled` L730 in `quickstart_nist_application_yaml`
  > 'true' is not of type 'boolean' - automatically coerced (string to boolean)
- **W9003** `rELBWeb` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.AccessLoggingPolicy.EmitInterval` L765 in `quickstart_nist_application_yaml`
  > '60' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rELBWeb` (AWS::ElasticLoadBalancing::LoadBalancer) → `Properties.AccessLoggingPolicy.Enabled` L766 in `quickstart_nist_application_yaml`
  > 'true' is not of type 'boolean' - automatically coerced (string to boolean)
- **W9003** `rRDSInstanceMySQL` (AWS::RDS::DBInstance) → `Properties.MultiAZ` L1020 in `quickstart_nist_application_yaml`
  > 'true' is not of type 'boolean' - automatically coerced (string to boolean)
- **W9003** `rRDSInstanceMySQL` (AWS::RDS::DBInstance) → `Properties.StorageEncrypted` L1021 in `quickstart_nist_application_yaml`
  > 'true' is not of type 'boolean' - automatically coerced (string to boolean)
- **W9003** `rSecurityGroupApp` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupEgress.0.FromPort` L1070 in `quickstart_nist_application_yaml`
  > '443' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupApp` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupEgress.0.ToPort` L1072 in `quickstart_nist_application_yaml`
  > '443' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupApp` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupEgress.1.FromPort` L1074 in `quickstart_nist_application_yaml`
  > '80' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupApp` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupEgress.1.ToPort` L1076 in `quickstart_nist_application_yaml`
  > '80' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupApp` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress.0.FromPort` L1080 in `quickstart_nist_application_yaml`
  > '443' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupApp` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress.0.ToPort` L1082 in `quickstart_nist_application_yaml`
  > '443' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupAppInstance` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress.0.FromPort` L1098 in `quickstart_nist_application_yaml`
  > '443' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupAppInstance` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress.0.ToPort` L1100 in `quickstart_nist_application_yaml`
  > '443' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupAppInstance` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress.1.FromPort` L1103 in `quickstart_nist_application_yaml`
  > '80' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupAppInstance` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress.1.ToPort` L1105 in `quickstart_nist_application_yaml`
  > '80' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupAppInstance` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress.2.FromPort` L1108 in `quickstart_nist_application_yaml`
  > '22' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupAppInstance` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress.2.ToPort` L1110 in `quickstart_nist_application_yaml`
  > '22' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupRDS` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress.0.FromPort` L1124 in `quickstart_nist_application_yaml`
  > '3306' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupRDS` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress.0.ToPort` L1128 in `quickstart_nist_application_yaml`
  > '3306' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupWeb` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress.0.FromPort` L1143 in `quickstart_nist_application_yaml`
  > '443' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupWeb` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress.0.ToPort` L1145 in `quickstart_nist_application_yaml`
  > '443' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupWebInstance` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress.0.FromPort` L1155 in `quickstart_nist_application_yaml`
  > '443' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupWebInstance` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress.0.ToPort` L1157 in `quickstart_nist_application_yaml`
  > '443' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupWebInstance` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress.1.FromPort` L1160 in `quickstart_nist_application_yaml`
  > '80' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupWebInstance` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress.1.ToPort` L1162 in `quickstart_nist_application_yaml`
  > '80' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupWebInstance` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress.2.FromPort` L1165 in `quickstart_nist_application_yaml`
  > '22' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rSecurityGroupWebInstance` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress.2.ToPort` L1167 in `quickstart_nist_application_yaml`
  > '22' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rWebContentBucket` (AWS::S3::Bucket) → `Properties.LifecycleConfiguration.Rules.0.ExpirationInDays` L1183 in `quickstart_nist_application_yaml`
  > '2555' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rWebContentBucket` (AWS::S3::Bucket) → `Properties.LifecycleConfiguration.Rules.0.Transition.TransitionInDays` L1192 in `quickstart_nist_application_yaml`
  > '90' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `rAMIComplianceFunction` (AWS::Lambda::Function) → `Properties.Timeout` L95 in `quickstart_nist_config_rules_yaml`
  > '30' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `ApplicationTemplate` (AWS::CloudFormation::Stack) → `Properties.TimeoutInMinutes` L384 in `quickstart_nist_high_main_yaml`
  > '30' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `ConfigRulesTemplate` (AWS::CloudFormation::Stack) → `Properties.TimeoutInMinutes` L408 in `quickstart_nist_high_main_yaml`
  > '20' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `IamTemplate` (AWS::CloudFormation::Stack) → `Properties.TimeoutInMinutes` L421 in `quickstart_nist_high_main_yaml`
  > '20' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `LoggingTemplate` (AWS::CloudFormation::Stack) → `Properties.TimeoutInMinutes` L442 in `quickstart_nist_high_main_yaml`
  > '20' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `ManagementVpcTemplate` (AWS::CloudFormation::Stack) → `Properties.TimeoutInMinutes` L523 in `quickstart_nist_high_main_yaml`
  > '20' is not of type 'integer' - automatically coerced (string to integer)
- **W9003** `ProductionVpcTemplate` (AWS::CloudFormation::Stack) → `Properties.TimeoutInMinutes` L577 in `quickstart_nist_high_main_yaml`
  > '20' is not of type 'integer' - automatically coerced (string to integer)

### W2508 - 10 findings

- **W2508** `rSecurityGroupBastion` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress` L689 in `quickstart_nist_vpc_management_yaml`
  > Security group allows 0.0.0.0/0 access to sensitive port 22 (range 22-22)
- **W2508** `rSecurityGroupPeered` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress` L704 in `quickstart_nist_vpc_management_yaml`
  > Security group allows 0.0.0.0/0 access to sensitive port 22 (range 22-22)
- **W2508** `rSecurityGroupMgmtBastion` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress` L620 in `quickstart_nist_vpc_production_yaml`
  > Security group allows 0.0.0.0/0 access to sensitive port 22 (range 22-22)
- **W2508** `OpenShiftInternalSecurityGroup` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress` L1057 in `quickstart_openshift_yaml`
  > Security group allows all traffic from 0.0.0.0/0 - sensitive port 1433 is exposed
- **W2508** `OpenShiftInternalSecurityGroup` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress` L1057 in `quickstart_openshift_yaml`
  > Security group allows all traffic from 0.0.0.0/0 - sensitive port 22 is exposed
- **W2508** `OpenShiftInternalSecurityGroup` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress` L1057 in `quickstart_openshift_yaml`
  > Security group allows all traffic from 0.0.0.0/0 - sensitive port 27017 is exposed
- **W2508** `OpenShiftInternalSecurityGroup` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress` L1057 in `quickstart_openshift_yaml`
  > Security group allows all traffic from 0.0.0.0/0 - sensitive port 3306 is exposed
- **W2508** `OpenShiftInternalSecurityGroup` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress` L1057 in `quickstart_openshift_yaml`
  > Security group allows all traffic from 0.0.0.0/0 - sensitive port 3389 is exposed
- **W2508** `OpenShiftInternalSecurityGroup` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress` L1057 in `quickstart_openshift_yaml`
  > Security group allows all traffic from 0.0.0.0/0 - sensitive port 5432 is exposed
- **W2508** `OpenShiftInternalSecurityGroup` (AWS::EC2::SecurityGroup) → `Properties.SecurityGroupIngress` L1057 in `quickstart_openshift_yaml`
  > Security group allows all traffic from 0.0.0.0/0 - sensitive port 6379 is exposed

### I9003 - 7 findings

- **I9003** in `good_generic_yaml`
  > No region supplied; region-scoped instance/node types were validated against all regions. A value reported valid here may still be unavailable in your target region - pass a region to validate against
- **I9003** in `integration_aws-ec2-instance_yaml`
  > No region supplied; region-scoped instance/node types were validated against all regions. A value reported valid here may still be unavailable in your target region - pass a region to validate against
- **I9003** in `integration_cfn-gather_yaml`
  > No region supplied; region-scoped instance/node types were validated against all regions. A value reported valid here may still be unavailable in your target region - pass a region to validate against
- **I9003** in `integration_formats_yaml`
  > No region supplied; region-scoped instance/node types were validated against all regions. A value reported valid here may still be unavailable in your target region - pass a region to validate against
- **I9003** in `public_watchmaker_json`
  > No region supplied; region-scoped instance/node types were validated against all regions. A value reported valid here may still be unavailable in your target region - pass a region to validate against
- **I9003** in `quickstart_nist_vpc_management_yaml`
  > No region supplied; region-scoped instance/node types were validated against all regions. A value reported valid here may still be unavailable in your target region - pass a region to validate against
- **I9003** in `quickstart_openshift_yaml`
  > No region supplied; region-scoped instance/node types were validated against all regions. A value reported valid here may still be unavailable in your target region - pass a region to validate against

### W2502 - 6 findings

- **W2502** `ApplicationTemplate` (AWS::CloudFormation::Stack) → `DependsOn` L277 in `quickstart_nist_high_main_yaml`
  > Resource 'ApplicationTemplate' has DependsOn 'ProductionVpcTemplate' which is conditional (condition 'EulaAccepted'), but 'ApplicationTemplate' does not have a matching condition
- **W2502** `ConfigRulesTemplate` (AWS::CloudFormation::Stack) → `DependsOn` L388 in `quickstart_nist_high_main_yaml`
  > Resource 'ConfigRulesTemplate' has DependsOn 'IamTemplate' which is conditional (condition 'EulaAccepted'), but 'ConfigRulesTemplate' does not have a matching condition
- **W2502** `ConfigRulesTemplate` (AWS::CloudFormation::Stack) → `DependsOn` L388 in `quickstart_nist_high_main_yaml`
  > Resource 'ConfigRulesTemplate' has DependsOn 'LoggingTemplate' which is conditional (condition 'EulaAccepted'), but 'ConfigRulesTemplate' does not have a matching condition
- **W2502** `ConfigRulesTemplate` (AWS::CloudFormation::Stack) → `DependsOn` L388 in `quickstart_nist_high_main_yaml`
  > Resource 'ConfigRulesTemplate' has DependsOn 'ProductionVpcTemplate' which is conditional (condition 'EulaAccepted'), but 'ConfigRulesTemplate' does not have a matching condition
- **W2502** `ManagementVpcTemplate` (AWS::CloudFormation::Stack) → `DependsOn` L445 in `quickstart_nist_high_main_yaml`
  > Resource 'ManagementVpcTemplate' has DependsOn 'ProductionVpcTemplate' which is conditional (condition 'EulaAccepted'), but 'ManagementVpcTemplate' does not have a matching condition
- **W2502** `rDeepSecurityInfrastructureTemplate` (AWS::CloudFormation::Stack) → `DependsOn` L333 in `quickstart_nist_vpc_management_yaml`
  > Resource 'rDeepSecurityInfrastructureTemplate' has DependsOn 'rRouteMgmtProdDMZ' which is conditional (condition 'cCreatePeeringProduction'), but 'rDeepSecurityInfrastructureTemplate' does not have a

### W9010 - 6 findings

- **W9010** `myInstance` (AWS::EC2::Instance) → `Properties.ImageId` L28 in `good_conditions_yaml`
  > Hardcoded AMI ID - use a parameter or mapping for portability
- **W9010** `MyEC2Instance` (AWS::EC2::Instance) → `Properties.ImageId` L75 in `good_generic_yaml`
  > Hardcoded AMI ID - use a parameter or mapping for portability
- **W9010** `MyEC2Instance1` (AWS::EC2::Instance) → `Properties.ImageId` L95 in `good_generic_yaml`
  > Hardcoded AMI ID - use a parameter or mapping for portability
- **W9010** `Instance1` (AWS::EC2::Instance) → `Properties.ImageId` L28 in `integration_formats_yaml`
  > Hardcoded AMI ID - use a parameter or mapping for portability
- **W9010** `MyInstance` (AWS::EC2::Instance) → `Properties.ImageId` L94 in `integration_resources-cloudformation-init_yaml`
  > Hardcoded AMI ID - use a parameter or mapping for portability
- **W9010** `AnsibleConfigServer` (AWS::EC2::Instance) → `Properties.ImageId` L355 in `quickstart_openshift_yaml`
  > Hardcoded AMI ID - use a parameter or mapping for portability

### W9013 - 2 findings

- **W9013** `LambdaFunction` (AWS::Lambda::Function) L160 in `good_generic_yaml`
  > Hardcoded account ID in ARN - use AWS::AccountId pseudo-parameter
- **W9013** `SkillFunction` (AWS::Lambda::Function) L7 in `good_transform_list_transform_not_sam_yaml`
  > Hardcoded account ID in ARN - use AWS::AccountId pseudo-parameter

### F0001 - 1 findings

- **F0001** → `Resources` L21 in `integration_metdata_yaml`
  > Resources section must exist and be non-empty

### W2509 - 1 findings

- **W2509** → `Parameters.DBPassword` L6 in `integration_resources-cloudformation-init_yaml`
  > Parameter 'DBPassword' appears to be a password but does not have NoEcho set to true

### W2512 - 1 findings

- **W2512** `rSysAdminPolicy` (AWS::IAM::ManagedPolicy) L275 in `quickstart_nist_iam_yaml`
  > IAM policy uses NotAction which grants all actions except those listed - consider using Action instead

### W9002 - 1 findings

- **W9002** `TestPipeline` (AWS::CodePipeline::Pipeline) → `Properties.RoleArn` L12 in `good_resources_codepipeline_yaml`
  > Property 'RoleArn' has a hardcoded ARN - use Ref, GetAtt, or a parameter instead

## Per-Template Breakdown - 21 templates with mismatches

### `bad_transform_serverless_template_yaml` - 10 mismatches (0 TP, 3 FP, 0 EE, 7 FN)

- FN: `F3003` ×2, `E2533`, `E3039`, `F3002`, `F3012`, `F3018`
- FP: `E0001` ×3

### `issues_sam_w_conditions_yaml` - 10 mismatches (0 TP, 10 FP, 29 EE, 0 FN)

- FP: `I3011` ×8, `I4010` ×2
- EE: `I9001` ×23, `I9040` ×6

### `good_transform_yaml` - 4 mismatches (0 TP, 4 FP, 2 EE, 0 FN)

- FP: `I3011` ×2, `I4010` ×2
- EE: `I9040` ×2

### `bad_resources_cognito_userpool_tag_is_list_yaml` - 3 mismatches (1 TP, 3 FP, 0 EE, 0 FN)

- FP: `I3011` ×2, `I4010`

### `good_resources_cognito_userpool_tag_is_string_map_yaml` - 3 mismatches (0 TP, 3 FP, 0 EE, 0 FN)

- FP: `I3011` ×2, `I4010`

### `integration_aws-ec2-networkinterface_yaml` - 3 mismatches (1 TP, 2 FP, 2 EE, 1 FN)

- FN: `F3002`
- FP: `F3020` ×2
- EE: `I9001`, `I9040`

### `good_conditions_yaml` - 2 mismatches (0 TP, 2 FP, 3 EE, 0 FN)

- FP: `I4010` ×2
- EE: `I9001`, `I9040`, `W9010`

### `good_functions_get_stack_output_yaml` - 2 mismatches (0 TP, 2 FP, 10 EE, 0 FN)

- FP: `I4010` ×2
- EE: `I9040` ×10

### `good_generic_yaml` - 2 mismatches (0 TP, 2 FP, 28 EE, 0 FN)

- FP: `I4010` ×2
- EE: `I9001` ×16, `I9040` ×8, `W9010` ×2, `I9003`, `W9013`

### `good_transform_serverless_api_yaml` - 2 mismatches (0 TP, 2 FP, 2 EE, 0 FN)

- FP: `I4010` ×2
- EE: `I9040` ×2

### `good_transform_serverless_function_yaml` - 2 mismatches (0 TP, 2 FP, 3 EE, 0 FN)

- FP: `I4010` ×2
- EE: `I9040` ×3

### `good_transform_serverless_ignore_globals_yaml` - 2 mismatches (1 TP, 2 FP, 3 EE, 0 FN)

- FP: `I4010` ×2
- EE: `I9040` ×3

### `good_minimal_yaml` - 1 mismatches (0 TP, 1 FP, 1 EE, 0 FN)

- FP: `I4010`
- EE: `I9040`

### `good_resources_codepipeline_yaml` - 1 mismatches (0 TP, 1 FP, 3 EE, 0 FN)

- FP: `I4010`
- EE: `I9001`, `I9040`, `W9002`

### `good_transform_list_transform_many_yaml` - 1 mismatches (0 TP, 1 FP, 1 EE, 0 FN)

- FP: `I4010`
- EE: `I9040`

### `good_transform_list_transform_not_sam_yaml` - 1 mismatches (0 TP, 1 FP, 2 EE, 0 FN)

- FP: `I4010`
- EE: `I9040`, `W9013`

### `good_transform_list_transform_yaml` - 1 mismatches (0 TP, 1 FP, 1 EE, 0 FN)

- FP: `I4010`
- EE: `I9040`

### `good_transform_serverless_globals_yaml` - 1 mismatches (1 TP, 1 FP, 1 EE, 0 FN)

- FP: `I4010`
- EE: `I9040`

### `integration_getatt-types_yaml` - 1 mismatches (10 TP, 0 FP, 17 EE, 1 FN)

- FN: `E9004`
- EE: `I9001` ×10, `I9040` ×7

### `quickstart_nist_application_yaml` - 1 mismatches (48 TP, 0 FP, 113 EE, 1 FN)

- FN: `W1030`
- EE: `W9003` ×53, `I9001` ×50, `I9040` ×10

### `quickstart_nist_config_rules_yaml` - 1 mismatches (7 TP, 1 FP, 16 EE, 0 FN)

- FP: `E2533`
- EE: `I9001` ×13, `I9040` ×2, `W9003`

## Inputs Excluded from Parity Comparison

These templates cannot be compared because no counterpart exists in the
other tool's output. They are excluded from precision/recall scoring.

### cfn-lint results with no engine report — 9 templates, 18 diagnostics

- `good_functions_getatt_serverless_function_version_yaml` (0 diagnostics)
- `good_functions_getatt_serverless_webfunction_yaml` (0 diagnostics)
- `good_functions_sub_serverless_function_version_yaml` (0 diagnostics)
- `good_transform_yaml_alias_serverless_yaml` (0 diagnostics)
- `integration_creationpolicy_yaml` (6 diagnostics)
- `integration_updatepolicy_yaml` (3 diagnostics)
- `integration_yaml-alias-amplification_yaml` (1 diagnostics)
- `integration_yaml-alias-scalar_yaml` (5 diagnostics)
- `integration_yaml-alias_yaml` (3 diagnostics)

### Engine reports with no cfn-lint result — 714 templates, 13442 diagnostics

- `bad_E1050_dynamic_ref_malformed_yaml` (4 diagnostics)
- `bad_E1150_network_interfaces_groupset_multi_yaml` (9 diagnostics)
- `bad_E2530_I2530_snapstart_sourced_tables_yaml` (14 diagnostics)
- `bad_E3019_four_way_group_yaml` (14 diagnostics)
- `bad_E3019_identity_reference_forms_yaml` (23 diagnostics)
- `bad_E3022_equivalent_subnet_forms_yaml` (15 diagnostics)
- `bad_E3023_cname_conditional_record_counts_yaml` (7 diagnostics)
- `bad_E3023_cname_projection_covering_yaml` (3 diagnostics)
- `bad_E3023_conditional_record_items_yaml` (6 diagnostics)
- `bad_E3023_record_value_projection_covering_yaml` (6 diagnostics)
- `bad_E3023_recordsetgroup_projection_covering_yaml` (7 diagnostics)
- `bad_E3024_duplicate_tag_keys_yaml` (19 diagnostics)
- `bad_E3029_alias_projection_covering_yaml` (4 diagnostics)
- `bad_E3031_cognito_user_pool_domain_pattern_yaml` (20 diagnostics)
- `bad_E3032_E3002_E3689_conditional_constraints_yaml` (37 diagnostics)
- `bad_E3048_fargate_projection_covering_yaml` (9 diagnostics)
- `bad_E3059_subnet_outside_every_vpc_cidr_yaml` (20 diagnostics)
- `bad_E3060_subnet_overlap_in_one_branch_yaml` (18 diagnostics)
- `bad_E3505_conditional_service_defaults_yaml` (49 diagnostics)
- `bad_E3505_sqs_default_visibility_timeout_yaml` (10 diagnostics)
- `bad_E3512_opensearch_access_policy_yaml` (5 diagnostics)
- `bad_E3663_reserved_environment_keys_yaml` (3 diagnostics)
- `bad_E3679_classic_elb_listener_index_yaml` (7 diagnostics)
- `bad_E3679_https_listener_beside_referenced_certificate_yaml` (4 diagnostics)
- `bad_E3680_alb_fewer_than_two_subnets_yaml` (15 diagnostics)
- `bad_E3682_aurora_exclusive_mixed_case_yaml` (8 diagnostics)
- `bad_E3696_lambda_log_levels_require_json_yaml` (16 diagnostics)
- `bad_E3699_authorizer_literal_and_param_rest_api_yaml` (13 diagnostics)
- `bad_E3699_method_authorizer_rest_api_mismatch_yaml` (9 diagnostics)
- `bad_E3717_E3718_E3719_E3723_conditional_constraints_yaml` (20 diagnostics)
- `bad_E3719_aurora_cluster_member_backup_retention_yaml` (7 diagnostics)
- `bad_E8007_condition_undefined_in_expr_yaml` (3 diagnostics)
- `bad_E9001_unknown_resource_type_yaml` (2 diagnostics)
- `bad_E9002_inverted_port_range_egress_and_standalone_yaml` (20 diagnostics)
- `bad_E9014_invalid_event_patterns_yaml` (72 diagnostics)
- `bad_E9015_s3_lifecycle_empty_object_size_range_yaml` (13 diagnostics)
- `bad_E9016_s3_lifecycle_transition_out_of_order_yaml` (19 diagnostics)
- `bad_E9017_s3_lifecycle_transition_minimum_storage_duration_yaml` (21 diagnostics)
- `bad_E9018_s3_storage_lens_group_empty_ranges_yaml` (26 diagnostics)
- `bad_E9019_s3_intelligent_tiering_deep_archive_not_after_archive_yaml` (11 diagnostics)
- `bad_E9020_s3_replication_destination_without_versioning_yaml` (15 diagnostics)
- `bad_E9021_E9023_s3_lifecycle_duplicates_yaml` (22 diagnostics)
- `bad_E9024_omni_dashboard_body_shape_yaml` (41 diagnostics)
- `bad_E9106_condition_cycle_yaml` (3 diagnostics)
- `bad_F2002_ssm_parameter_type_invalid_yaml` (4 diagnostics)
- `bad_F2002_unsupported_ssm_parameter_type_yaml` (3 diagnostics)
- `bad_F3002_whole_properties_negated_constraints_yaml` (18 diagnostics)
- `bad_F3003_F3033_batch_unmanaged_service_role_yaml` (10 diagnostics)
- `bad_F3003_conditional_nested_required_yaml` (16 diagnostics)
- `bad_F3006_invalid_aws_namespaces_yaml` (8 diagnostics)
- `bad_F3012_novalue_container_type_yaml` (4 diagnostics)
- `bad_F3018_conditional_required_novalue_yaml` (5 diagnostics)
- `bad_F3031_log_group_name_dollar_brace_yaml` (3 diagnostics)
- `bad_F3032_whole_properties_item_cardinality_yaml` (2 diagnostics)
- `bad_F6101_getatt_ref_typed_object_attribute_yaml` (11 diagnostics)
- `bad_I3100_previous_generation_sourced_routes_yaml` (15 diagnostics)
- `bad_I4010_cdk_synthesized_missing_context_json` (9 diagnostics)
- `bad_I4010_context_missing_json` (14 diagnostics)
- `bad_I4010_context_missing_yaml` (14 diagnostics)
- `bad_I9001_conditional_create_only_yaml` (5 diagnostics)
- `bad_W1019_sub_unused_key_yaml` (4 diagnostics)
- `bad_W1028_allowedvalues_excludes_literal_yaml` (3 diagnostics)
- `bad_W1028_whole_properties_nested_branch_yaml` (4 diagnostics)
- `bad_W1030_parameter_default_constraints_yaml` (49 diagnostics)
- `bad_W1051_secretsmanager_at_arn_yaml` (3 diagnostics)
- `bad_W1053_dynref_spaces_yaml` (4 diagnostics)
- `bad_W1054_raw_pseudo_param_yaml` (6 diagnostics)
- `bad_W2501_nested_password_W1011_exact_path_yaml` (6 diagnostics)
- `bad_W2530_snapstart_conditional_apply_on_yaml` (18 diagnostics)
- `bad_W2530_snapstart_version_not_coexisting_yaml` (16 diagnostics)
- `bad_W3010_full_coverage_yaml` (43 diagnostics)
- `bad_W3030_enum_case_insensitive_mismatch_yaml` (4 diagnostics)
- `bad_W3660_api_gateway_body_mixing_yaml` (21 diagnostics)
- `bad_W3671_spotfleet_ebs_iops_yaml` (5 diagnostics)
- `bad_W3687_ports_ignored_by_protocol_yaml` (24 diagnostics)
- `bad_W3688_snapshot_identifier_from_parameter_yaml` (16 diagnostics)
- `bad_W4011_context_missing_why_yaml` (15 diagnostics)
- `bad_W4012_context_schema_violation_yaml` (21 diagnostics)
- `bad_W4012_resource_context_intrinsics_yaml` (21 diagnostics)
- `bad_W4012_template_context_intrinsic_yaml` (6 diagnostics)
- `bad_W9006_every_allowed_value_too_long_json` (6 diagnostics)
- `bad_W9007_duplicate_objects_different_key_order_yaml` (6 diagnostics)
- `bad_W9052_scenario_product_covering_yaml` (9 diagnostics)
- `bad_W9053_equivalent_conditions_yaml` (4 diagnostics)
- `bad_aurora_with_allocated_storage_yaml` (9 diagnostics)
- `bad_cloudfront_bad_alias_yaml` (3 diagnostics)
- `bad_cloudfront_bad_origin_yaml` (3 diagnostics)
- `bad_codepipeline_bad_artifact_counts_yaml` (5 diagnostics)
- `bad_codepipeline_bad_artifacts_yaml` (6 diagnostics)
- `bad_conditions_and_yaml` (14 diagnostics)
- `bad_conditions_condition_functions_json` (33 diagnostics)
- `bad_conditions_equals_not_useful_yaml` (7 diagnostics)
- `bad_conditions_equals_yaml` (17 diagnostics)
- `bad_conditions_properties_fn_if_json` (5 diagnostics)
- `bad_conditions_yaml` (30 diagnostics)
- `bad_core_E3001_resource_shape_yaml` (19 diagnostics)
- `bad_core_conditions_list_yaml` (2 diagnostics)
- `bad_core_conditions_missing_yaml` (3 diagnostics)
- `bad_core_conditions_yaml` (36 diagnostics)
- `bad_core_config_configure_e3012_yaml` (5 diagnostics)
- `bad_core_config_invalid_json_json` (0 diagnostics)
- `bad_core_config_invalid_yaml_yaml` (0 diagnostics)
- `bad_core_config_parameters_yaml` (1 diagnostics)
- `bad_core_directives_yaml` (14 diagnostics)
- `bad_core_mandatory_checks_yaml` (14 diagnostics)
- `bad_core_parse_invalid_map_yaml` (0 diagnostics)
- `bad_core_parse_malformed_core_tag_yaml` (0 diagnostics)
- `bad_core_parse_multiple_documents_yaml` (0 diagnostics)
- `bad_core_parse_null_key_yaml` (0 diagnostics)
- `bad_core_resource_attributes_yaml` (23 diagnostics)
- `bad_core_sections_not_objects_yaml` (4 diagnostics)
- `bad_cross_resource_task10_yaml` (41 diagnostics)
- `bad_deprecated_type_yaml` (4 diagnostics)
- `bad_duplicate_json` (8 diagnostics)
- `bad_duplicate_primary_id_multi_yaml` (6 diagnostics)
- `bad_duplicate_primary_id_yaml` (8 diagnostics)
- `bad_duplicate_yaml` (8 diagnostics)
- `bad_dynamodb_attribute_mismatch_yaml` (7 diagnostics)
- `bad_dynamodb_prod_no_kms_yaml` (4 diagnostics)
- `bad_dynamodb_provisioned_no_throughput_yaml` (7 diagnostics)
- `bad_ecr_policy_no_statement_yaml` (3 diagnostics)
- `bad_ecs_awsvpc_port_mismatch_yaml` (5 diagnostics)
- `bad_ecs_dynamic_port_no_traffic_yaml` (11 diagnostics)
- `bad_ecs_fargate_mismatch_yaml` (11 diagnostics)
- `bad_ecs_role_no_boundary_yaml` (8 diagnostics)
- `bad_elb_http_443_yaml` (5 diagnostics)
- `bad_empty_file_yaml` (0 diagnostics)
- `bad_equals_wrong_arity_yaml` (4 diagnostics)
- `bad_fargate_bad_cpu_memory_yaml` (9 diagnostics)
- `bad_fargate_daemon_yaml` (16 diagnostics)
- `bad_findinmap_bad_yaml` (3 diagnostics)
- `bad_formatters_yaml` (8 diagnostics)
- `bad_functions_base64_yaml` (8 diagnostics)
- `bad_functions_findinmap_default_value_no_transform_yaml` (3 diagnostics)
- `bad_functions_findinmap_enhanced_invalid_key_yaml` (4 diagnostics)
- `bad_functions_foreach_no_transform_yaml` (4 diagnostics)
- `bad_functions_get_stack_output_json` (10 diagnostics)
- `bad_functions_get_stack_output_yaml` (14 diagnostics)
- `bad_functions_getaz_yaml` (22 diagnostics)
- `bad_functions_import_value_yaml` (6 diagnostics)
- `bad_functions_join_yaml` (10 diagnostics)
- `bad_functions_length_no_transform_yaml` (6 diagnostics)
- `bad_functions_ref_yaml` (40 diagnostics)
- `bad_functions_relationship_conditions_yaml` (16 diagnostics)
- `bad_functions_select_yaml` (22 diagnostics)
- `bad_functions_sub_needed_yaml` (25 diagnostics)
- `bad_functions_tojsonstring_no_transform_yaml` (5 diagnostics)
- `bad_generic_yaml` (74 diagnostics)
- `bad_getatt_object_attribute_member_yaml` (5 diagnostics)
- `bad_hard_coded_arn_properties_yaml` (10 diagnostics)
- `bad_hardcoded_partition_yaml` (7 diagnostics)
- `bad_iam_bad_statement_yaml` (1 diagnostics)
- `bad_iam_ref_with_path_yaml` (6 diagnostics)
- `bad_iam_wildcard_all_types_yaml` (5 diagnostics)
- `bad_if_wrong_arity_yaml` (5 diagnostics)
- `bad_invalid_deletion_policy_yaml` (4 diagnostics)
- `bad_invalid_mapping_structure_yaml` (4 diagnostics)
- `bad_invalid_update_replace_policy_yaml` (4 diagnostics)
- `bad_issues_yaml` (6 diagnostics)
- `bad_json_parse_json` (0 diagnostics)
- `bad_lambda_image_handler_intrinsic_yaml` (5 diagnostics)
- `bad_lambda_no_snapstart_yaml` (4 diagnostics)
- `bad_lambda_permission_no_source_account_yaml` (6 diagnostics)
- `bad_lambda_snapstart_bad_runtime_yaml` (5 diagnostics)
- `bad_lambda_snapstart_no_version_yaml` (3 diagnostics)
- `bad_lambda_sqs_timeout_yaml` (10 diagnostics)
- `bad_lambda_zip_no_handler_yaml` (4 diagnostics)
- `bad_lambda_zipfile_java_yaml` (6 diagnostics)
- `bad_lifecycle_conditional_invalid_policies_yaml` (23 diagnostics)
- `bad_lifecycle_policy_shapes_yaml` (21 diagnostics)
- `bad_limit_numbers_yaml` (909 diagnostics)
- `bad_limit_size_yaml` (2097 diagnostics)
- `bad_mappings_name_yaml` (3 diagnostics)
- `bad_mappings_used_yaml` (6 diagnostics)
- `bad_module_with_tags_yaml` (1 diagnostics)
- `bad_modules_bad_has_create_policy_yaml` (2 diagnostics)
- `bad_modules_bad_has_tags_yaml` (1 diagnostics)
- `bad_modules_bad_has_update_policy_yaml` (2 diagnostics)
- `bad_modules_bad_uses_module_metadata_yaml` (0 diagnostics)
- `bad_noecho_yaml` (6 diagnostics)
- `bad_not_cloudformation_yaml` (2 diagnostics)
- `bad_opensearch_instance_type_yaml` (10 diagnostics)
- `bad_output_invalid_references_yaml` (4 diagnostics)
- `bad_output_invalid_targets_yaml` (7 diagnostics)
- `bad_output_value_not_string_yaml` (12 diagnostics)
- `bad_override_complete_yaml` (12 diagnostics)
- `bad_override_exclude_yaml` (5 diagnostics)
- `bad_override_include_yaml` (10 diagnostics)
- `bad_override_required_yaml` (3 diagnostics)
- `bad_param_constraints_yaml` (12 diagnostics)
- `bad_param_number_default_yaml` (6 diagnostics)
- `bad_parameters_F2012_cdl_default_split_yaml` (14 diagnostics)
- `bad_parameters_configuration_yaml` (36 diagnostics)
- `bad_parameters_default_yaml` (23 diagnostics)
- `bad_pipeline_no_source_first_stage_yaml` (8 diagnostics)
- `bad_previous_gen_instance_yaml` (7 diagnostics)
- `bad_previous_generation_instances_yaml` (28 diagnostics)
- `bad_properties_ebs_yaml` (26 diagnostics)
- `bad_properties_password_yaml` (34 diagnostics)
- `bad_properties_rt_association_yaml` (22 diagnostics)
- `bad_properties_sg_ingress_yaml` (48 diagnostics)
- `bad_rds_dbclusterinstanceclass_invalid_yaml` (10 diagnostics)
- `bad_rds_dbinstanceclass_mixed_case_engine_yaml` (9 diagnostics)
- `bad_rds_public_yaml` (11 diagnostics)
- `bad_redshift_internet_accessible_yaml` (15 diagnostics)
- `bad_refs_yaml` (25 diagnostics)
- `bad_resource_policy_no_statement_yaml` (5 diagnostics)
- `bad_resources_backup_test_backup_plan_lifecycle_rule_yml` (1 diagnostics)
- `bad_resources_circular_dependency_2_yaml` (20 diagnostics)
- `bad_resources_circular_dependency_dependson_yaml` (6 diagnostics)
- `bad_resources_circular_dependency_yaml` (64 diagnostics)
- `bad_resources_cloudformation_stack_nested_yaml` (3 diagnostics)
- `bad_resources_cloudformation_stacks_yaml` (10 diagnostics)
- `bad_resources_cloudfront_invalid_aliases_yaml` (10 diagnostics)
- `bad_resources_codepipeline_stages_second_stage_yaml` (7 diagnostics)
- `bad_resources_creation_policy_unsupported_e3055_yaml` (4 diagnostics)
- `bad_resources_deletionpolicy_yaml` (32 diagnostics)
- `bad_resources_dynamodb_attributes_transform_e3639_yaml` (21 diagnostics)
- `bad_resources_dynamodb_conditional_scenarios_yaml` (16 diagnostics)
- `bad_resources_dynamodb_provisioned_throughput_e3639_yaml` (40 diagnostics)
- `bad_resources_dynamodb_undefined_attribute_definition_yaml` (6 diagnostics)
- `bad_resources_dynamodb_unused_attribute_definition_1_yaml` (6 diagnostics)
- `bad_resources_dynamodb_unused_attribute_definition_2_yaml` (6 diagnostics)
- `bad_resources_ecs_fargate_conditional_properties_yaml` (6 diagnostics)
- `bad_resources_ecs_fargate_numeric_spellings_e3047_yaml` (47 diagnostics)
- `bad_resources_ecs_fargate_properties_e3048_yaml` (113 diagnostics)
- `bad_resources_ecs_fargate_task_sizes_e3047_yaml` (80 diagnostics)
- `bad_resources_elasticache_cache_cluster_failover_yaml` (32 diagnostics)
- `bad_resources_iam_iam_policy_conditional_policies_yaml` (8 diagnostics)
- `bad_resources_iam_iam_policy_yaml` (27 diagnostics)
- `bad_resources_iam_identity_policy_conditional_novalue_e3510_yaml` (3 diagnostics)
- `bad_resources_iam_identity_policy_e3510_yaml` (24 diagnostics)
- `bad_resources_iam_identity_policy_wildcard_service_yaml` (2 diagnostics)
- `bad_resources_iam_instanceprofile_roles_yaml` (2 diagnostics)
- `bad_resources_iam_managed_policy_description_yaml` (2 diagnostics)
- `bad_resources_iam_ref_with_path_yaml` (14 diagnostics)
- `bad_resources_iam_resource_policy_yaml` (4 diagnostics)
- `bad_resources_lambda_function_property_value_limits_yaml` (19 diagnostics)
- `bad_resources_lambda_required_properties_yaml` (14 diagnostics)
- `bad_resources_name_yaml` (6 diagnostics)
- `bad_resources_primary_identifiers_yaml` (40 diagnostics)
- `bad_resources_properties_atleastone_yaml` (3 diagnostics)
- `bad_resources_properties_custom_yaml` (1 diagnostics)
- `bad_resources_properties_list_duplicates_yaml` (5 diagnostics)
- `bad_resources_properties_primitive_types_map_yaml` (8 diagnostics)
- `bad_resources_properties_string_size_yaml` (10 diagnostics)
- `bad_resources_properties_templated_code_yaml` (6 diagnostics)
- `bad_resources_rds_instance_sizes_yaml` (51 diagnostics)
- `bad_resources_rds_not_enum_master_username_join_yaml` (5 diagnostics)
- `bad_resources_rds_not_enum_master_username_yaml` (9 diagnostics)
- `bad_resources_s3_access-control-obsolete_yaml` (6 diagnostics)
- `bad_resources_sns_topic_name_yaml` (4 diagnostics)
- `bad_resources_uniqueNames_yaml` (4 diagnostics)
- `bad_resources_update_policy_unsupported_e3016_yaml` (4 diagnostics)
- `bad_resources_updatereplacepolicy_yaml` (34 diagnostics)
- `bad_route53_conditional_record_arrays_yaml` (22 diagnostics)
- `bad_route53_conditional_scenarios_yaml` (13 diagnostics)
- `bad_route53_yaml` (44 diagnostics)
- `bad_s3_tiering_bad_days_yaml` (7 diagnostics)
- `bad_sagemaker_instance_types_yaml` (53 diagnostics)
- `bad_sam_api_missing_stagename_yaml` (1 diagnostics)
- `bad_sam_connector_missing_destination_yaml` (1 diagnostics)
- `bad_sam_connector_missing_source_yaml` (1 diagnostics)
- `bad_sam_function_autopublishalias_invalid_name_yaml` (1 diagnostics)
- `bad_sam_function_capacityprovider_with_vpcconfig_yaml` (1 diagnostics)
- `bad_sam_function_deploymentpreference_without_alias_yaml` (1 diagnostics)
- `bad_sam_function_dlq_invalid_type_yaml` (1 diagnostics)
- `bad_sam_function_dlq_missing_targetarn_yaml` (1 diagnostics)
- `bad_sam_function_functionscaling_without_capacityprovider_yaml` (1 diagnostics)
- `bad_sam_function_image_with_handler_runtime_yaml` (1 diagnostics)
- `bad_sam_function_packagetype_invalid_yaml` (1 diagnostics)
- `bad_sam_function_provisioned_concurrency_without_alias_yaml` (1 diagnostics)
- `bad_sam_function_url_config_missing_authtype_yaml` (1 diagnostics)
- `bad_sam_function_versiondeletionpolicy_without_alias_yaml` (1 diagnostics)
- `bad_sam_function_zip_missing_runtime_handler_yaml` (1 diagnostics)
- `bad_sam_function_zip_with_imageuri_yaml` (1 diagnostics)
- `bad_sam_globals_not_dict_yaml` (1 diagnostics)
- `bad_sam_globals_section_not_dict_yaml` (1 diagnostics)
- `bad_sam_globals_unknown_property_yaml` (1 diagnostics)
- `bad_sam_globals_unknown_section_yaml` (1 diagnostics)
- `bad_sam_graphqlapi_missing_auth_yaml` (1 diagnostics)
- `bad_sam_layerversion_invalid_compatible_architectures_yaml` (1 diagnostics)
- `bad_sam_layerversion_invalid_retention_policy_yaml` (1 diagnostics)
- `bad_sam_simpletable_primarykey_invalid_type_yaml` (1 diagnostics)
- `bad_sam_simpletable_primarykey_missing_type_yaml` (1 diagnostics)
- `bad_sam_statemachine_both_definitions_yaml` (1 diagnostics)
- `bad_sam_statemachine_no_definition_yaml` (1 diagnostics)
- `bad_sam_transform_bogus_name_yaml` (3 diagnostics)
- `bad_sam_transform_wrong_date_yaml` (3 diagnostics)
- `bad_schema_additional_props_yaml` (5 diagnostics)
- `bad_schema_composition_yaml` (10 diagnostics)
- `bad_schema_conditional_type_yaml` (4 diagnostics)
- `bad_schema_enum_violation_yaml` (6 diagnostics)
- `bad_schema_format_violation_yaml` (7 diagnostics)
- `bad_schema_lifecycle_yaml` (19 diagnostics)
- `bad_schema_numeric_bounds_yaml` (7 diagnostics)
- `bad_schema_property_constraints_yaml` (14 diagnostics)
- `bad_schema_required_xor_conditional_yaml` (7 diagnostics)
- `bad_schema_string_length_yaml` (4 diagnostics)
- `bad_schema_structural_yaml` (18 diagnostics)
- `bad_schema_type_mismatch_yaml` (6 diagnostics)
- `bad_schema_unique_items_yaml` (5 diagnostics)
- `bad_schema_write_only_yaml` (6 diagnostics)
- `bad_security_issues_yaml` (5 diagnostics)
- `bad_sg_bad_port_range_yaml` (4 diagnostics)
- `bad_sg_open_egress_yaml` (4 diagnostics)
- `bad_simple_sub_param_yaml` (3 diagnostics)
- `bad_sns_cross_account_yaml` (3 diagnostics)
- `bad_some_logs_stream_lambda_yaml` (26 diagnostics)
- `bad_sqs_fifo_no_suffix_yaml` (9 diagnostics)
- `bad_sqs_fifo_standard_dlq_yaml` (14 diagnostics)
- `bad_ssm_document_invalid_yaml` (5 diagnostics)
- `bad_stepfunctions_bad_start_at_yaml` (4 diagnostics)
- `bad_stepfunctions_invalid_state_yaml` (5 diagnostics)
- `bad_string_yaml` (0 diagnostics)
- `bad_sub_needed_yaml` (6 diagnostics)
- `bad_sub_nested_intrinsic_yaml` (5 diagnostics)
- `bad_subnet_outside_vpc_yaml` (8 diagnostics)
- `bad_subnet_overlap_multi_yaml` (28 diagnostics)
- `bad_subnet_overlap_yaml` (15 diagnostics)
- `bad_template_yaml` (0 diagnostics)
- `bad_templates_base_date_yaml` (2 diagnostics)
- `bad_templates_base_null_yaml` (3 diagnostics)
- `bad_templates_base_yaml` (4 diagnostics)
- `bad_templates_description_object_yaml` (2 diagnostics)
- `bad_templates_transform_invalid_entries_yaml` (4 diagnostics)
- `bad_transform_auto_publish_alias_yaml` (2 diagnostics)
- `bad_transform_no_properties_yaml` (1 diagnostics)
- `bad_transform_serverless_auto_publish_alias_yaml` (1 diagnostics)
- `bad_undefined_condition_yaml` (3 diagnostics)
- `bad_unique_items_yaml` (3 diagnostics)
- `bad_unknown_properties_yaml` (6 diagnostics)
- `cdk_DemoStack.template_json` (25 diagnostics)
- `cdk_amazon-mq-rabbitmq-lambda--AmazonMqRabbitmqLambdaStack.template_json` (53 diagnostics)
- `cdk_amplify-console-app--AmplifyConsoleApp.template_json` (6 diagnostics)
- `cdk_api-cors-lambda-crud-dynamodb--ApiLambdaCrudDynamoDBExample.template_json` (98 diagnostics)
- `cdk_api-gateway-async-lambda-invocation--ApiGatewayAsyncLambdaStack.template_json` (38 diagnostics)
- `cdk_api-gateway-lambda-token-authorizer--gateway-lambda-auth-stack.template_json` (37 diagnostics)
- `cdk_api-gateway-parallel-step-functions--apigateway-parallel-stepfunctions-stack-2.template_json` (51 diagnostics)
- `cdk_api-gateway-parallel-step-functions--apigatewayparallelstepfunctionsstack2nestedstacklambda9F5CAB08.nested.template_json` (33 diagnostics)
- `cdk_api-websocket-lambda-dynamodb--chat-app.template_json` (27 diagnostics)
- `cdk_application-load-balancer--LoadBalancerStack.template_json` (79 diagnostics)
- `cdk_appsync-graphql-dynamodb--CdkAppsyncDemoStack.template_json` (23 diagnostics)
- `cdk_appsync-graphql-eventbridge--AppSyncEventBridge.template_json` (18 diagnostics)
- `cdk_appsync-graphql-http--AppSyncGraphQLHTTPExample.template_json` (18 diagnostics)
- `cdk_aspects--SampleStack.template_json` (18 diagnostics)
- `cdk_aws-transfer-sftp-server--IncomingDataStack-dev.template_json` (4 diagnostics)
- `cdk_aws-transfer-sftp-server--SftpServerStack-dev.template_json` (57 diagnostics)
- `cdk_aws-transfer-sftp-server--SftpServerStack-prod.template_json` (57 diagnostics)
- `cdk_backup-s3--AwsBackupS3Stack.template_json` (7 diagnostics)
- `cdk_batch-ecr-openmp--AwsBatchOpenmpBenchmarkStack.template_json` (66 diagnostics)
- `cdk_classic-load-balancer--LoadBalancerStack.template_json` (68 diagnostics)
- `cdk_cloudfront-functions--DemoCloudfrontFunctionsStack.template_json` (13 diagnostics)
- `cdk_codepipeline-build-deploy--CodepipelineBuildDeployStack.template_json` (118 diagnostics)
- `cdk_cognito-api-lambda--CognitoProtectedApi.template_json` (27 diagnostics)
- `cdk_custom-logical-names--MyStack.template_json` (4 diagnostics)
- `cdk_custom-resource--CustomResourceDemoStack.template_json` (10 diagnostics)
- `cdk_custom-resource-provider--CustomResourceDemoStack.template_json` (13 diagnostics)
- `cdk_ddb-stream-lambda-sns--DdbStreamStack.template_json` (26 diagnostics)
- `cdk_ec2-instance--EC2Example.template_json` (47 diagnostics)
- `cdk_ec2-instance-connect-endpoint--integ-testing-eicendpoint.template_json` (44 diagnostics)
- `cdk_ecs-cluster--MyFirstEcsCluster.template_json` (55 diagnostics)
- `cdk_ecs-cross-stack-load-balancer--CrossStackLBInfra.template_json` (42 diagnostics)
- `cdk_ecs-cross-stack-load-balancer--SplitAtListener-LBStack.template_json` (8 diagnostics)
- `cdk_ecs-cross-stack-load-balancer--SplitAtListener-ServiceStack.template_json` (35 diagnostics)
- `cdk_ecs-cross-stack-load-balancer--SplitAtTargetGroup-LBStack.template_json` (15 diagnostics)
- `cdk_ecs-cross-stack-load-balancer--SplitAtTargetGroup-ServiceStack.template_json` (27 diagnostics)
- `cdk_ecs-ecs-service-with-logging--Willkommen.template_json` (76 diagnostics)
- `cdk_ecs-ecs-service-with-task-networking--ec2-service-with-task-networking.template_json` (76 diagnostics)
- `cdk_ecs-ecs-service-with-task-placement--sample-aws-ecs-integ-ecs.template_json` (73 diagnostics)
- `cdk_ecs-fargate-application-load-balanced-service--Bonjour.template_json` (84 diagnostics)
- `cdk_ecs-fargate-service-with-auto-scaling--aws-fargate-application-autoscaling.template_json` (77 diagnostics)
- `cdk_ecs-fargate-service-with-logging--Willkommen.template_json` (60 diagnostics)
- `cdk_eventbridge-lambda--EventBridgeLambdaStack.template_json` (15 diagnostics)
- `cdk_http-proxy-apigateway--HttpProxy.template_json` (17 diagnostics)
- `cdk_imagebuilder--ImagebuilderStack.template_json` (33 diagnostics)
- `cdk_inspector2--Inspector2EnableDelegatedAdminAccountStack.template_json` (9 diagnostics)
- `cdk_inspector2--Inspector2EnableStack.template_json` (5 diagnostics)
- `cdk_inspector2--Inspector2MonitoringStack.template_json` (23 diagnostics)
- `cdk_lambda-cloudwatch-dashboard--LambdaCloudwatchDashboardStack.template_json` (11 diagnostics)
- `cdk_lambda-cron--LambdaCronExample.template_json` (11 diagnostics)
- `cdk_lambda-layer--LambdaLayerStack.template_json` (8 diagnostics)
- `cdk_lambda-manage-s3-event-notification--AStack.template_json` (5 diagnostics)
- `cdk_lambda-manage-s3-event-notification--BStack.template_json` (4 diagnostics)
- `cdk_lambda-manage-s3-event-notification--SharedStack.template_json` (8 diagnostics)
- `cdk_my-widget-service--MyWidgetServiceStack.template_json` (60 diagnostics)
- `cdk_pat-the-big-fan--TheBigFanStack.template_json` (51 diagnostics)
- `cdk_pat-the-cloudwatch-dashboard--TheCloudwatchDashboardStack.template_json` (30 diagnostics)
- `cdk_pat-the-destined-lambda--TheDestinedLambdaStack.template_json` (58 diagnostics)
- `cdk_pat-the-dynamo-streamer--TheDynamoStreamerStack.template_json` (31 diagnostics)
- `cdk_pat-the-eventbridge-atm--TheEventbridgeAtmStack.template_json` (66 diagnostics)
- `cdk_pat-the-eventbridge-circuit-breaker--TheEventbridgeCircuitBreakerStack.template_json` (50 diagnostics)
- `cdk_pat-the-eventbridge-etl--TheEventbridgeEtlStack.template_json` (103 diagnostics)
- `cdk_pat-the-lambda-circuit-breaker--TheLambdaCircuitBreakerStack.template_json` (20 diagnostics)
- `cdk_pat-the-saga-stepfunction--TheSagaStepfunctionSingleTableStack.template_json` (75 diagnostics)
- `cdk_pat-the-scalable-webhook--TheScalableWebhookStack.template_json` (51 diagnostics)
- `cdk_pat-the-scheduled-lambda--TheScheduledLambdaStack.template_json` (14 diagnostics)
- `cdk_pat-the-simple-graphql-service--TheSimpleGraphqlServiceStack.template_json` (40 diagnostics)
- `cdk_pat-the-simple-webservice--TheSimpleWebserviceStack.template_json` (20 diagnostics)
- `cdk_pat-the-state-machine--TheStateMachineStack.template_json` (19 diagnostics)
- `cdk_pat-the-waf-apigateway--APIGatewayStack.template_json` (27 diagnostics)
- `cdk_pat-the-waf-apigateway--TheWafStack.template_json` (6 diagnostics)
- `cdk_pat-the-xray-tracer--TheXrayDynamoFlow.template_json` (17 diagnostics)
- `cdk_pat-the-xray-tracer--TheXrayHttpFlow.template_json` (15 diagnostics)
- `cdk_pat-the-xray-tracer--TheXraySQSFlow.template_json` (25 diagnostics)
- `cdk_pat-the-xray-tracer--TheXraySnsFlow.template_json` (27 diagnostics)
- `cdk_pat-the-xray-tracer--TheXrayTracerStack.template_json` (25 diagnostics)
- `cdk_py-api-cors-lambda--ApiCorsLambdaStack.template_json` (29 diagnostics)
- `cdk_py-api-eventbridge-lambda--ApiEventBridgeLambdaStack.template_json` (49 diagnostics)
- `cdk_py-api-sqs-lambda--ApiSqsLambdaStack.template_json` (25 diagnostics)
- `cdk_py-athena-s3-glue--DemoAthenaS3GlueStack.template_json` (29 diagnostics)
- `cdk_py-datasync-s3--cdk-datasync-s3-to-s3-iam.template_json` (10 diagnostics)
- `cdk_py-datasync-s3--cdk-datasync-s3-to-s3.template_json` (11 diagnostics)
- `cdk_py-docker-app-with-asg-alb--ASGStack.template_json` (41 diagnostics)
- `cdk_py-docker-app-with-asg-alb--NetworkStack.template_json` (39 diagnostics)
- `cdk_py-docker-app-with-asg-alb--RDSStack.template_json` (18 diagnostics)
- `cdk_py-docker-app-with-asg-alb--StorageStack.template_json` (9 diagnostics)
- `cdk_py-dynamodb-lambda--dynamodb-lambda.template_json` (21 diagnostics)
- `cdk_py-ec2-cloudwatch--ec2-cloudwatch.template_json` (80 diagnostics)
- `cdk_py-ecs-serviceconnect--CdkExamplesServiceConnectStack.template_json` (46 diagnostics)
- `cdk_py-ecs-serviceconnect--CdkExamplesServiceConnectStackEcrStack6B6F0F99.nested.template_json` (9 diagnostics)
- `cdk_py-ecs-serviceconnect--CdkExamplesServiceConnectStackEcsStack19C526D0.nested.template_json` (63 diagnostics)
- `cdk_py-emr--emr-cluster.template_json` (37 diagnostics)
- `cdk_py-iotcore--CdkIotThingStack.template_json` (29 diagnostics)
- `cdk_py-lambda-cron--LambdaCronExample.template_json` (10 diagnostics)
- `cdk_py-lambda-from-container--LambdaContainerFunctionStack.template_json` (7 diagnostics)
- `cdk_py-lambda-layer--LambdaLayerExample.template_json` (9 diagnostics)
- `cdk_py-stepfunctions--aws-stepfunctions-integ.template_json` (13 diagnostics)
- `cdk_py-url-shortener--urlshort-app.template_json` (45 diagnostics)
- `cdk_py-url-shortener--urlshort-load-test.template_json` (20 diagnostics)
- `cdk_r53-resolver--R53ResolverStack.template_json` (36 diagnostics)
- `cdk_rekognition-lambda-s3-trigger--RekognitionLambdaS3TriggerStack.template_json` (20 diagnostics)
- `cdk_resource-overrides--resource-overrides.template_json` (41 diagnostics)
- `cdk_route53-resolver-dns-firewall--Route53ResolverDnsFirewallStack.template_json` (57 diagnostics)
- `cdk_s3-object-lambda--S3ObjectLambdaStack.template_json` (18 diagnostics)
- `cdk_ssm-document-association--SsmDocumentAssociationStack.template_json` (31 diagnostics)
- `cdk_static-site-basic--MyStaticSite.template_json` (11 diagnostics)
- `cdk_stepfunction-external-definition--StepfunctionExternalDefinitionStack.template_json` (20 diagnostics)
- `cdk_stepfunctions-job-poller--aws-stepfunctions-integ.template_json` (15 diagnostics)
- `empty_yaml` (0 diagnostics)
- `gh-issues_issue-144_yaml` (4 diagnostics)
- `gh-issues_issue-183_yaml` (15 diagnostics)
- `gh-issues_issue-184_yaml` (7 diagnostics)
- `gh-issues_issue-185_yaml` (0 diagnostics)
- `gh-issues_issue-186-clb_json` (3 diagnostics)
- `gh-issues_issue-186-imagebuilder_json` (3 diagnostics)
- `gh-issues_issue-194_json` (2 diagnostics)
- `gh-issues_issue-201_json` (3 diagnostics)
- `gh-issues_issue-226_yaml` (7 diagnostics)
- `gh-issues_issue-235_yaml` (232 diagnostics)
- `gh-issues_issue-246_yaml` (4 diagnostics)
- `gh-issues_issue-247_json` (3 diagnostics)
- `gh-issues_issue-264_yaml` (11 diagnostics)
- `gh-issues_issue-278_yaml` (2 diagnostics)
- `gh-issues_issue-339_yaml` (4 diagnostics)
- `gh-issues_issue-34-w2506-overfire_json` (2 diagnostics)
- `gh-issues_issue-34_json` (10 diagnostics)
- `gh-issues_issue-357_yaml` (6 diagnostics)
- `gh-issues_issue-35_yaml` (2 diagnostics)
- `gh-issues_issue-36_yaml` (5 diagnostics)
- `gh-issues_issue-37_yaml` (8 diagnostics)
- `gh-issues_issue-38_json` (3 diagnostics)
- `gh-issues_issue-39_json` (7 diagnostics)
- `gh-issues_issue-40_yaml` (17 diagnostics)
- `gh-issues_issue-41_json` (5 diagnostics)
- `gh-issues_issue-42-if_yaml` (12 diagnostics)
- `gh-issues_issue-42-ref_yaml` (11 diagnostics)
- `gh-issues_issue-42_yaml` (12 diagnostics)
- `gh-issues_issue-44_json` (5 diagnostics)
- `gh-issues_issue-45_json` (5 diagnostics)
- `gh-issues_issue-46_json` (8 diagnostics)
- `gh-issues_issue-47_json` (6 diagnostics)
- `gh-issues_issue-49_yaml` (16 diagnostics)
- `gh-issues_issue-50_json` (2 diagnostics)
- `gh-issues_issue-52_json` (6 diagnostics)
- `gh-issues_issue-53_json` (78 diagnostics)
- `gh-issues_issue-54-bare_json` (2 diagnostics)
- `gh-issues_issue-54-with-ownership_json` (3 diagnostics)
- `gh-issues_issue-54_json` (4 diagnostics)
- `gh-issues_issue-55_json` (2 diagnostics)
- `gh-issues_issue-56_json` (3 diagnostics)
- `gh-issues_issue-57_json` (2 diagnostics)
- `gh-issues_issue-61_json` (5 diagnostics)
- `gh-issues_issue-62_json` (7 diagnostics)
- `gh-issues_issue-63_json` (3 diagnostics)
- `gh-issues_issue-65_json` (9 diagnostics)
- `gh-issues_issue-67_json` (3 diagnostics)
- `gh-issues_issue-68_json` (11 diagnostics)
- `gh-issues_issue-69_yaml` (3 diagnostics)
- `good_E3019_identity_no_false_positive_yaml` (12 diagnostics)
- `good_E3022_multi_element_join_distinct_yaml` (8 diagnostics)
- `good_E3031_cognito_user_pool_domain_pattern_yaml` (10 diagnostics)
- `good_E3505_sqs_default_visibility_timeout_covers_function_yaml` (12 diagnostics)
- `good_E3505_unresolved_dynamic_and_covering_yaml` (56 diagnostics)
- `good_E3663_custom_environment_key_yaml` (1 diagnostics)
- `good_E3680_alb_subnet_counts_yaml` (21 diagnostics)
- `good_E3682_aurora_exclusive_mixed_case_yaml` (7 diagnostics)
- `good_E3696_lambda_log_levels_json_yaml` (7 diagnostics)
- `good_E9001_aws_cdk_metadata_yaml` (3 diagnostics)
- `good_E9002_port_range_exemptions_yaml` (22 diagnostics)
- `good_E9014_valid_event_patterns_yaml` (14 diagnostics)
- `good_E9015_s3_lifecycle_object_size_ranges_yaml` (6 diagnostics)
- `good_E9016_s3_lifecycle_transition_order_yaml` (5 diagnostics)
- `good_E9018_s3_storage_lens_group_ranges_yaml` (31 diagnostics)
- `good_E9019_s3_intelligent_tiering_order_yaml` (5 diagnostics)
- `good_E9020_s3_replication_destination_versioning_yaml` (9 diagnostics)
- `good_E9021_E9023_s3_lifecycle_duplicates_yaml` (6 diagnostics)
- `good_E9024_omni_dashboard_body_shape_yaml` (27 diagnostics)
- `good_F3002_whole_properties_negated_constraints_yaml` (14 diagnostics)
- `good_F3031_pseudo_parameter_sub_yaml` (3 diagnostics)
- `good_W1028_pseudo_param_branches_reachable_yaml` (2 diagnostics)
- `good_W2530_snapstart_unreachable_or_published_yaml` (22 diagnostics)
- `good_W3010_getazs_not_flagged_yaml` (8 diagnostics)
- `good_W3694_sns_lambda_alias_endpoint_yaml` (15 diagnostics)
- `good_apigateway_method_authorizer_same_rest_api_yaml` (11 diagnostics)
- `good_aurora_dbinstance_yaml` (7 diagnostics)
- `good_both_forms_yaml` (5 diagnostics)
- `good_cdk_bootstrap_version_rule_json` (2 diagnostics)
- `good_cloudfront_valid_yaml` (2 diagnostics)
- `good_codepipeline_artifact_counts_yaml` (3 diagnostics)
- `good_complex_conditions_yaml` (16 diagnostics)
- `good_conditional_constraints_composite_keys_and_monitoring_yaml` (21 diagnostics)
- `good_conditional_constraints_within_limits_yaml` (21 diagnostics)
- `good_conditions_and_yaml` (1 diagnostics)
- `good_core_conditions_yaml` (30 diagnostics)
- `good_core_config_cfn_lint_json` (1 diagnostics)
- `good_core_config_cfn_lint_yaml` (1 diagnostics)
- `good_core_config_default_e3012_yaml` (5 diagnostics)
- `good_core_config_only_i1002_yaml` (1 diagnostics)
- `good_core_config_only_i1003_yaml` (1 diagnostics)
- `good_core_config_parameters_yaml` (1 diagnostics)
- `good_core_directives_yaml` (4 diagnostics)
- `good_core_resource_attributes_yaml` (12 diagnostics)
- `good_custom_is-defined_yaml` (24 diagnostics)
- `good_custom_is-not-defined_yaml` (16 diagnostics)
- `good_custom_numeric-inequalities-large_yaml` (11 diagnostics)
- `good_custom_numeric-inequalities-small_yaml` (11 diagnostics)
- `good_decode_parsing_json` (2 diagnostics)
- `good_decode_yaml11_scalars_yaml` (1 diagnostics)
- `good_deletion_policies_yaml` (13 diagnostics)
- `good_dynamodb_provisioned_yaml` (6 diagnostics)
- `good_dynamodb_valid_attributes_yaml` (6 diagnostics)
- `good_ecs_awsvpc_valid_yaml` (4 diagnostics)
- `good_ecs_fargate_ddb_valid_yaml` (83 diagnostics)
- `good_ecs_fargate_decimal_units_yaml` (44 diagnostics)
- `good_ecs_fargate_parameterized_cpu_memory_yaml` (31 diagnostics)
- `good_ecs_fargate_units_and_sizes_yaml` (45 diagnostics)
- `good_ecs_fargate_valid_yaml` (8 diagnostics)
- `good_ecs_fargate_yaml` (11 diagnostics)
- `good_elb_https_empty_sslcertificateid_yaml` (2 diagnostics)
- `good_enum_case_insensitive_casing_yaml` (12 diagnostics)
- `good_functions_dynamic_reference_embedded_yaml` (10 diagnostics)
- `good_functions_findinmap_default_value_yaml` (25 diagnostics)
- `good_functions_findinmap_enhanced_yaml` (22 diagnostics)
- `good_functions_findinmap_yaml` (8 diagnostics)
- `good_functions_foreach_yaml` (5 diagnostics)
- `good_functions_ref_yaml` (0 diagnostics)
- `good_functions_relationship_conditions_sam_yaml` (7 diagnostics)
- `good_functions_relationship_conditions_yaml` (8 diagnostics)
- `good_functions_select_string_index_yaml` (12 diagnostics)
- `good_functions_split_get_stack_output_yaml` (5 diagnostics)
- `good_functions_sub_needed_custom_excludes_yaml` (7 diagnostics)
- `good_functions_sub_needed_transform_yaml` (1 diagnostics)
- `good_functions_sub_needed_yaml` (18 diagnostics)
- `good_functions_sub_yaml` (25 diagnostics)
- `good_getatt_provisioned_product_outputs_yaml` (4 diagnostics)
- `good_getatt_ref_typed_nested_attribute_yaml` (9 diagnostics)
- `good_getazs_resolves_current_regions_yaml` (10 diagnostics)
- `good_good_conditions_valid_refs_yaml` (3 diagnostics)
- `good_iam_conditional_resource_arns_yaml` (0 diagnostics)
- `good_iam_intrinsic_resource_arns_schema_valid_yaml` (10 diagnostics)
- `good_iam_intrinsic_resource_arns_yaml` (2 diagnostics)
- `good_iam_valid_yaml` (2 diagnostics)
- `good_kms_key_identifier_forms_yaml` (12 diagnostics)
- `good_lambda_permission_source_account_yaml` (6 diagnostics)
- `good_lambda_permission_sourcearn_ref_no_account_yaml` (5 diagnostics)
- `good_lambda_snapstart_yaml` (5 diagnostics)
- `good_lambda_zipfile_yaml` (4 diagnostics)
- `good_lifecycle_intrinsic_scenarios_yaml` (2 diagnostics)
- `good_mappings_name_yaml` (2 diagnostics)
- `good_mappings_used_yaml` (5 diagnostics)
- `good_mappings_valid_yaml` (3 diagnostics)
- `good_metadata_context_complete_yaml` (13 diagnostics)
- `good_modules_minimal_yaml` (2 diagnostics)
- `good_neptune_valid_instanceclass_yaml` (5 diagnostics)
- `good_no_value_yaml` (17 diagnostics)
- `good_no_w3010_on_unlisted_type_yaml` (9 diagnostics)
- `good_output_value_string_yaml` (5 diagnostics)
- `good_override_complete_yaml` (9 diagnostics)
- `good_override_required_yaml` (3 diagnostics)
- `good_param_constraints_valid_yaml` (4 diagnostics)
- `good_parameters_F2012_cdl_default_split_yaml` (7 diagnostics)
- `good_parameters_default_yaml` (17 diagnostics)
- `good_parameters_not_used_parameters_yaml` (9 diagnostics)
- `good_parameters_used_transform_language_extension_json` (5 diagnostics)
- `good_parameters_used_transform_removed_yaml` (2 diagnostics)
- `good_parameters_used_transforms_yaml` (9 diagnostics)
- `good_properties_ec2_vpc_yaml` (25 diagnostics)
- `good_properties_rt_association_yaml` (13 diagnostics)
- `good_redshift_private_yaml` (29 diagnostics)
- `good_redshift_valid_nodetype_yaml` (9 diagnostics)
- `good_reference_values_are_not_literals_yaml` (12 diagnostics)
- `good_region_conditional_resource_type_yaml` (5 diagnostics)
- `good_resources_backup_test_backup_plan_lifecycle_rule_yml` (2 diagnostics)
- `good_resources_cloudformation_nested_stack_dynamic_yaml` (2 diagnostics)
- `good_resources_cloudformation_stack_nested_yaml` (3 diagnostics)
- `good_resources_cloudformation_stacks_yaml` (21 diagnostics)
- `good_resources_cloudfront_aliases_yaml` (2 diagnostics)
- `good_resources_deletionpolicy_yaml` (8 diagnostics)
- `good_resources_dynamodb_attributes_transform_object_yaml` (14 diagnostics)
- `good_resources_dynamodb_attributes_transform_yaml` (21 diagnostics)
- `good_resources_dynamodb_attributes_yaml` (10 diagnostics)
- `good_resources_dynamodb_conditional_scenarios_yaml` (7 diagnostics)
- `good_resources_ecs_fargate_conditional_properties_yaml` (1 diagnostics)
- `good_resources_elasticache_cache_cluster_failover_yaml` (49 diagnostics)
- `good_resources_iam_iam_policy_conditional_policies_yaml` (2 diagnostics)
- `good_resources_iam_identity_policy_wildcard_partition_yaml` (1 diagnostics)
- `good_resources_iam_instance_profile_yaml` (8 diagnostics)
- `good_resources_iam_managed_policy_description_yaml` (2 diagnostics)
- `good_resources_iam_policy_yaml` (3 diagnostics)
- `good_resources_iam_ref_with_path_yaml` (13 diagnostics)
- `good_resources_iam_resource_policy_yaml` (2 diagnostics)
- `good_resources_lambda_image_uri_intrinsic_yaml` (3 diagnostics)
- `good_resources_lambda_required_properties_yaml` (10 diagnostics)
- `good_resources_name_yaml` (4 diagnostics)
- `good_resources_primary_identifiers_yaml` (19 diagnostics)
- `good_resources_properties_allowed_pattern_yaml` (4 diagnostics)
- `good_resources_properties_az_cdk_yaml` (6 diagnostics)
- `good_resources_properties_custom_yaml` (1 diagnostics)
- `good_resources_properties_exclusive_yaml` (9 diagnostics)
- `good_resources_properties_hard_coded_arn_properties_cdk_yaml` (10 diagnostics)
- `good_resources_properties_hard_coded_arn_properties_sam_yaml` (9 diagnostics)
- `good_resources_properties_hard_coded_arn_properties_yaml` (5 diagnostics)
- `good_resources_properties_list_duplicates_yaml` (8 diagnostics)
- `good_resources_properties_password_yaml` (31 diagnostics)
- `good_resources_properties_string_size_yaml` (2 diagnostics)
- `good_resources_properties_templated_code_sam_yaml` (4 diagnostics)
- `good_resources_properties_templated_code_yaml` (3 diagnostics)
- `good_resources_rds_instance_sizes_yaml` (36 diagnostics)
- `good_resources_rds_not_enum_master_username_parameter_yaml` (3 diagnostics)
- `good_resources_s3_access-control-obsolete_yaml` (6 diagnostics)
- `good_resources_update_policy_supported_yaml` (13 diagnostics)
- `good_resources_updatereplacepolicy_yaml` (8 diagnostics)
- `good_route53_conditional_record_arrays_yaml` (10 diagnostics)
- `good_route53_conditional_record_items_yaml` (4 diagnostics)
- `good_route53_conditional_scenarios_yaml` (5 diagnostics)
- `good_sam_api_stagename_valid_yaml` (2 diagnostics)
- `good_sam_connector_valid_yaml` (4 diagnostics)
- `good_sam_function_deploymentpreference_with_alias_yaml` (2 diagnostics)
- `good_sam_function_dlq_valid_yaml` (2 diagnostics)
- `good_sam_function_image_valid_yaml` (2 diagnostics)
- `good_sam_function_provisioned_concurrency_with_alias_yaml` (2 diagnostics)
- `good_sam_function_runtime_handler_via_globals_yaml` (2 diagnostics)
- `good_sam_function_url_config_valid_yaml` (2 diagnostics)
- `good_sam_function_zip_valid_yaml` (2 diagnostics)
- `good_sam_globals_all_valid_sections_yaml` (2 diagnostics)
- `good_sam_globals_empty_yaml` (2 diagnostics)
- `good_sam_implicit_alias_ref_yaml` (4 diagnostics)
- `good_sam_implicit_httpapi_ref_yaml` (5 diagnostics)
- `good_sam_implicit_restapi_stage_ref_yaml` (4 diagnostics)
- `good_sam_implicit_role_getatt_dependson_yaml` (5 diagnostics)
- `good_sam_layerversion_valid_retention_and_arch_yaml` (1 diagnostics)
- `good_sam_simpletable_no_primarykey_yaml` (4 diagnostics)
- `good_sam_simpletable_valid_yaml` (4 diagnostics)
- `good_sam_statemachine_definition_only_yaml` (3 diagnostics)
- `good_schema_required_xor_resource_condition_yaml` (7 diagnostics)
- `good_schema_resource_yaml` (1 diagnostics)
- `good_schema_valid_resources_yaml` (5 diagnostics)
- `good_sg_icmpv6_type_code_yaml` (20 diagnostics)
- `good_simple_sub_prefix_yaml` (3 diagnostics)
- `good_some_logs_stream_lambda_yaml` (26 diagnostics)
- `good_sqs_fifo_valid_yaml` (7 diagnostics)
- `good_ssm_document_valid_yaml` (4 diagnostics)
- `good_ssm_parameter_name_type_yaml` (3 diagnostics)
- `good_stackset_conditional_template_source_yaml` (3 diagnostics)
- `good_stepfunctions_valid_yaml` (3 diagnostics)
- `good_string_length_unknowable_values_json` (11 diagnostics)
- `good_sub_not_needed_yaml` (3 diagnostics)
- `good_subnet_cidrs_across_vpcs_and_secondary_blocks_yaml` (24 diagnostics)
- `good_transform_applications_location_yaml` (8 diagnostics)
- `good_transform_auto_publish_alias_yaml` (4 diagnostics)
- `good_transform_auto_publish_code_sha256_yaml` (2 diagnostics)
- `good_transform_function_use_s3_uri_yaml` (2 diagnostics)
- `good_transform_function_using_image_yaml` (2 diagnostics)
- `good_transform_include_object_form_yaml` (1 diagnostics)
- `good_transform_language_extension_yaml` (18 diagnostics)
- `good_transform_serverless_auto_publish_alias_yaml` (4 diagnostics)
- `good_transform_serverless_ignore_globals_supported_runtime_yaml` (5 diagnostics)
- `good_transform_step_function_local_definition_yaml` (2 diagnostics)
- `good_unique_items_deploy_time_values_json` (5 diagnostics)
- `good_unknown_resource_types_ignored_yaml` (2 diagnostics)
- `good_unresolved_values_are_present_yaml` (34 diagnostics)
- `good_vpc_subnets_yaml` (16 diagnostics)
- `integration_deployment-file-template_yaml` (15 diagnostics)
- `lsp_comprehensive_json` (43 diagnostics)
- `lsp_comprehensive_yaml` (45 diagnostics)
- `lsp_condition-usage_json` (22 diagnostics)
- `lsp_condition-usage_yaml` (37 diagnostics)
- `lsp_constants_json` (10 diagnostics)
- `lsp_constants_yaml` (10 diagnostics)
- `lsp_parameter_usage_json` (17 diagnostics)
- `lsp_parameter_usage_yaml` (22 diagnostics)
- `lsp_simple_json` (2 diagnostics)
- `lsp_simple_yaml` (2 diagnostics)
- `lsp_test-template_yaml` (6 diagnostics)
- `malformed_yaml` (0 diagnostics)
- `public_lambda-poller_json` (12 diagnostics)
- `public_rds-cluster_yaml` (10 diagnostics)
- `quickstart_config-rules_json` (24 diagnostics)
- `quickstart_iam_json` (15 diagnostics)
- `quickstart_nat-instance_json` (19 diagnostics)
- `quickstart_test_yaml` (15 diagnostics)
- `quickstart_vpc-management_json` (107 diagnostics)
- `quickstart_vpc_json` (219 diagnostics)

## Root-Cause Analysis

### False Negative Root Causes

| Cause | Count | % of FN | Rules |
|-------|------:|--------:|-------|
| Other | 8 | 80.00% | E2533, E9004, F3002, F3003, F3012, F3018 |
| Resource property validation | 1 | 10.00% | E3039 |
| Warning-level checks | 1 | 10.00% | W1030 |

### False Positive Root Causes

| Cause | Count | % of FP | Rules |
|-------|------:|--------:|-------|
| Extra informational findings | 24 | 54.55% | I4010 |
| Stricter than cfn-lint (informational) | 14 | 31.82% | I3011 |
| Other | 6 | 13.64% | E0001, E2533, F3020 |

## Location Mismatches - 1 matched pairs disagree on line

Same rule ID + resource + path, but the engine start line differs from
the reference. (Messages are not compared - wording may differ freely.)

Known benign class: on transformed (SAM) templates cfn-lint anchors
findings at the resource's first line because the
transform loses property line fidelity; the engine anchors at the
actual property line - deliberately more precise, not a defect.

- **I3042** `CognitoAuthorizer` → `Properties.ProviderARNs.0.Fn::Sub` in `integration_cfn-gather_yaml`: reference L60 vs engine L61


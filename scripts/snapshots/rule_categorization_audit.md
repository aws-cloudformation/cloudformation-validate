# Rule Correctness Audit

Static analysis of `src/rules/src/registry.rs` vs cfn-lint and the
severity model documented in `product.md`.

## Summary

- Total rules: **364**
- By severity: Fatal=69, Error=196, Warn=77, Info=22
- By true origin: CfnLint=255, Engine=39, Engine(collision)=1, Schema=69
- By category: BestPractice=61, Deprecation=10, Intrinsic=53, Parameter=8, Reference=2, Resource=132, Schema=27, Security=14, Structure=57
- cfn-lint reference: 333 rule IDs loaded
- E→F promoted rules: 48
- Engine-extra rules: 70

## 1. Origin correctness

True origin is computed by checking cfn-lint source, not the registry's
`origin:` field. Mismatches indicate the registry needs updating.

**4 issue(s) found.**

| ID | Registry origin | True origin | Note |
|----|-----------------|-------------|------|
| `I4010` | Engine | CfnLint | registry says Engine; cfn-lint has this exact ID |
| `W4011` | Engine | CfnLint | registry says Engine; cfn-lint has this exact ID |
| `W4012` | Engine | CfnLint | registry says Engine; cfn-lint has this exact ID |
| `W9003` | CfnLint | Engine | registry says CfnLint but no cfn-lint equivalent (exact ID or alias) exists |

## 2. Description parity vs cfn-lint

For non-Fatal CfnLint-origin rules, our description should align with
cfn-lint's `shortdesc`. Fatal rules are exempt

### Hard mismatches (8) - likely different rule

| ID | Sev | Sim | Our description | cfn-lint shortdesc |
|----|-----|----:|------------------|--------------------|
| `E3001` | Error | 0.00 | Basic CloudFormation Resource Check | SAM resource-level properties are ignored |
| `W3672` | Warn | 0.06 | EC2 launch template and Spot Fleet EBS volumes must keep Iops within the range their VolumeType supports | Validate block device mappings that are only checked at launch |
| `E3682` | Error | 0.07 | RDS Aurora DB instance must not set AllocatedStorage, CopyTagsToSnapshot, DeletionProtection, EnableIAMDatabaseAuthentication or MasterUserPassword | Validate when using Aurora certain properies aren't required |
| `E3714` | Error | 0.08 | Launch template security groups must be in the VPC of the template's network interface subnets | Validate LaunchTemplate SecurityGroup and Subnet are in the same VPC |
| `E1022` | Error | 0.09 | Fn::Join requires a string delimiter and a list of strings or string-producing intrinsics | Join validation of parameters |
| `E1024` | Error | 0.09 | Fn::Cidr requires a CIDR-format ipBlock string and integer count/cidrBits | Cidr validation of parameters |
| `E1031` | Error | 0.09 | Fn::ToJsonString argument must be a non-empty array/object or a supported function | ToJsonString validation of parameters |
| `W3702` | Warn | 0.09 | Lambda function layer ARNs must not name the awslayer pseudo-account | awslayer ARN format may not be available |

### Soft mismatches (35) - wording divergence

| ID | Sev | Sim | Our description | cfn-lint shortdesc |
|----|-----|----:|------------------|--------------------|
| `E0001` | Error | 0.10 | SAM (AWS::Serverless) transform would reject the template | Error found when transforming the template |
| `E1017` | Error | 0.10 | Fn::Select requires exactly two operands and a list source | Select validation of parameters |
| `E1019` | Error | 0.10 | Fn::Sub variable map values must be strings or string-producing intrinsics | Sub validation of parameters |
| `E1030` | Error | 0.11 | Fn::Length argument must be an array or a list-producing function | Length validation of parameters |
| `E3615` | Error | 0.11 | CloudWatch alarm Period must be 10, 20, 30, 60, or a multiple of 60 seconds | Validate the period is a valid value |
| `E8004` | Error | 0.11 | Fn::And must take between 2 and 10 boolean conditions | Check Fn::And structure for validity |
| `E8006` | Error | 0.11 | Fn::Or must take between 2 and 10 boolean conditions | Check Fn::Or structure for validity |
| `W3698` | Warn | 0.11 | VirtualName is ignored when Ebs is specified | Lower precedence block device mapping properties are ignored |
| `E1011` | Error | 0.12 | Fn::FindInMap operands must be strings or one of Ref/Fn::FindInMap | FindInMap validation of configuration |
| `E1018` | Error | 0.12 | Fn::Split source must be a string or a string-producing intrinsic | Split validation of parameters |
| `E1021` | Error | 0.12 | Fn::Base64 argument must be a string or a string-producing intrinsic | Base64 validation of parameters |
| `E3063` | Error | 0.12 | GuardDuty detectors cannot specify both DataSources and Features | Validate GuardDuty Detector property exclusivity |
| `E8005` | Error | 0.12 | Fn::Not must take exactly one boolean condition | Check Fn::Not structure for validity |
| `E1028` | Error | 0.14 | Fn::If condition must exist in Conditions section | Check Fn::If structure for validity |
| `E2531` | Error | 0.14 | Check if Lambda Function Runtimes are blocked for create | Validate if lambda runtime is deprecated |
| `E3681` | Error | 0.14 | ELBv2 target group Port, Protocol and VpcId are required for non-lambda target types and not allowed for lambda targets | Validate target group target type property restrictions |
| `E3718` | Error | 0.14 | API Gateway TOKEN and REQUEST authorizers must keep AuthorizerResultTtlInSeconds within 0 to 3600 | Validate API Gateway Authorizer TTL based on type |
| `E6003` | Error | 0.14 | Outputs section must be an object of named output definitions | Check the type of Outputs |
| `E8007` | Error | 0.14 | Condition function value must be a string referencing a defined condition | Check Condition structure for validity |
| `E3722` | Error | 0.15 | CloudFront cache behavior ForwardedValues Cookies Forward must be 'all', 'none', or 'whitelist' when no cache policy is used | Cookies Forward must be a valid enum when CachePolicyId is absent |
| `E3040` | Error | 0.17 | Read only property should not be specified | Validate we aren't configuring read only properties |
| `E3046` | Error | 0.17 | ECS container awslogs log driver requires Options with awslogs-group and awslogs-region | Validate ECS task logging configuration for awslogs |
| `E3674` | Error | 0.17 | EC2 instance with PrivateIpAddress must not set a network interface PrivateIpAddress or a primary private IP | Primary cannoy be True when PrivateIpAddress is specified |
| `E3719` | Error | 0.17 | RDS DB instances on non-Aurora engines must keep BackupRetentionPeriod at most 35 days | Validate RDS BackupRetentionPeriod configuration |
| `W1051` | Warn | 0.17 | Dynamic reference resolves secret value but property expects the secret ARN | Validate dynamic references to secrets manager are not used when a secrets manager ARN was expected |
| `E3688` | Error | 0.18 | EC2 security group rule FromPort and ToPort must both be -1 when either is -1 | Validate that to and from ports are both -1 |
| `E3709` | Error | 0.18 | RDS DB instance StorageEncrypted must match the storage encryption of its DB cluster | Validate RDS DBInstance StorageEncrypted matches DBCluster |
| `E1050` | Error | 0.22 | Dynamic reference must match the SSM, ssm-secure, or Secrets Manager format | Validate the structure of a dynamic reference |
| `E3696` | Error | 0.22 | Lambda log levels are not supported with text log format | LogLevel is not supported when LogFormat is set to Text |
| `E8003` | Error | 0.22 | Fn::Equals must take exactly two scalar operands | Check Fn::Equals structure for validity |
| `E1029` | Error | 0.25 | Substitution variable ${X} requires Fn::Sub | Sub is required if a variable is used in a string |
| `E8001` | Error | 0.25 | Conditions section must have valid structure | Conditions have appropriate properties |
| `W1019` | Warn | 0.25 | Parameter in Fn::Sub variable map is not used in the template string | Validate that parameters to a Fn::Sub are used |
| `E3712` | Error | 0.27 | Target tracking scaling policies require an Auto Scaling group with MaxSize greater than MinSize | TargetTrackingScaling policy requires ASG MaxSize greater than MinSize |
| `E3720` | Error | 0.27 | RDS DB instances with KmsKeyId must set StorageEncrypted to true for non-custom engines | Validate StorageEncrypted is set when KmsKeyId is specified |

## 3. Severity/category model compliance

### Warn in unexpected categories (7)

| ID | Category | Description |
|----|----------|-------------|
| `W1019` | Intrinsic | Parameter in Fn::Sub variable map is not used in the template string |
| `W1051` | Intrinsic | Dynamic reference resolves secret value but property expects the secret ARN |
| `W1054` | Intrinsic | String value matches a pseudo parameter; use Ref instead |
| `W1100` | Structure | YAML merge key '<<' is not supported by CloudFormation |
| `W1103` | Intrinsic | Unknown intrinsic function name |
| `W3030` | Schema | Value not in allowed enum |
| `W9052` | Structure | Deterministic validation budgets were exhausted; see report metadata for completeness impact |

## 4. Duplicate descriptions

_None._

## 5. Info rules that should likely be Warnings

_No candidates._

## 6. Engine rules implementing cfn-lint checks under a different ID

Engine-ID rules that implement a cfn-lint rule under a split or generic
ID (so an exact ID match is impossible). They are aliased to the cfn-lint
rule and PARTICIPATE in parity matching - an unmatched firing is a false
positive, not engine-extra. (There is no longer any blanket `ENGINE_STRICTER`
excuse list: rules cfn-lint also implements are never auto-waved-through.)

| ID | Severity | True origin | Description | cfn-lint rule |
|----|----------|-------------|-------------|---------------|
| `E9003` | Error | CfnLint | GetAtt return type may not match usage context | E1010, E1017 |
| `E9004` | Error | CfnLint | GetAtt attribute must exist on target resource type | E1010, E1017 |

## 7. Missing cfn-lint coverage

cfn-lint rules without a corresponding engine finding. A rule with the
same ID or an F-promoted equivalent counts as covered, and the remaining
rules are claimed through a different mechanism or not implemented.

### Not implemented (26)

| cfn-lint ID | Severity | Description | Source file |
|-------------|----------|-------------|-------------|
| `E0002` | Error | Error processing rule on the template | rule.py |
| `E0003` | Error | Error with cfn-lint configuration | config.py |
| `E1101` | Error | Validate an item against additional checks | CfnLint.py |
| `E3008` | Error | Validate an array in order | PrefixItems.py |
| `E3056` | Error | EC2 health check type cannot be combined with other types | AutoScalingGroupHealthCheckType.py |
| `E3064` | Error | Validate unique PrivateDnsEnabled per service per VPC | VpcEndpointPrivateDnsDuplicate.py |
| `E3065` | Error | Check if a list has more unique values than allowed | MaxUniqueItems.py |
| `E3066` | Error | SAM resource attributes require the Serverless Transform | ServerlessTransformAttributes.py |
| `E3514` | Error | Validate IAM resource policy resource ARNs | ResourcePolicyResourceArn.py |
| `E3673` | Error | Validate if an ImageId is required | InstanceImageId.py |
| `E3724` | Error | Validate Globals section and IgnoreGlobals entries | GlobalsTransform.py |
| `E3732` | Error | Prefix list entries exceed MaxEntries | PrefixListMaxEntries.py |
| `E3733` | Error | ConfigurationEndPoint is only available on clustered replication groups | ReplicationGroupConfigurationEndPoint.py |
| `E4001` | Error | Metadata Interface have appropriate properties | InterfaceConfiguration.py |
| `E4002` | Error | Validate the configuration of the Metadata section | Configuration.py |
| `E6103` | Error | Validate that output export names are unique | ExportUnique.py |
| `I1002` | Info | Validate approaching the template size limit | ApproachingLimitSize.py |
| `I3010` | Info | Resource limit | ApproachingMaxProperties.py |
| `W1101` | Warn | Validate if the template is using YAML aliases | UsingAlias.py |
| `W3001` | Warn | SAM resource-level properties are ignored | Configuration.py |
| `W3673` | Warn | Iops below the gp3 baseline is raised rather than rejected | EbsIopsAdjusted.py |
| `W3699` | Warn | ReplicaMode is ignored for non-Oracle/Db2 engines | DbInstanceReplicaModeIgnored.py |
| `W3700` | Warn | Non-standard Domain values are converted to vpc | EipDomain.py |
| `W3701` | Warn | SSM Parameter Name should not use /aws/ or /ssm/ prefix | ParameterNamePrefix.py |
| `W3704` | Warn | ForwardedValues is ignored when CachePolicyId is specified | DistributionCacheBehaviorForwardedValuesIgnored.py |
| `W3705` | Warn | MethodSettings entry is ignored without any setting properties | StageMethodSettingsIgnored.py |

### Covered via different mechanism (29)

These cfn-lint rule IDs have no matching engine ID; the claims below
name the engine rule or mechanism believed to cover them and are not
fixture-verified.

| cfn-lint ID | cfn-lint description | Our mechanism | Note |
|-------------|----------------------|---------------|------|
| `E0100` | Validate deployment file configuration | `out-of-scope` | CLI deployment file |
| `E0200` | Validate parameter file configuration | `out-of-scope` | CLI parameter file |
| `E1001` | Basic CloudFormation Template Configuration | `F0001/F0002/F0005` | Resources presence/non-empty and top-level structure |
| `E1003` | Validate the max size of a description | `F0011` | description max length 1024 |
| `E1157` | Validate KMS key ARN format | `schema-format` | KMS key ARN format (schema format field) |
| `E1158` | Validate SNS topic ARN format | `schema-format` | SNS topic ARN format (schema format field) |
| `E1159` | Validate ACM certificate ARN format | `schema-format` | ACM certificate ARN format (schema format field) |
| `E1160` | Validate Lambda function ARN format | `schema-format` | Lambda function ARN format (schema format field) |
| `E1161` | Validate S3 bucket name format | `schema-format` | S3 bucket name format (schema format field) |
| `E1162` | Validate KMS key ID format | `schema-format` | KMS key ID format (schema format field) |
| `E1164` | Validate KMS alias name format | `schema-format` | KMS alias name format (schema format field) |
| `E1700` | Rules have the appropriate configuration | `F8600` | Rules section config |
| `E1701` | Validate the configuration of Assertions | `F8603` | Rule Assertions required |
| `E1702` | Validate the configuration of Rules RuleCondition | `F8606` | Rule RuleCondition validation |
| `E2010` | Parameter limit not exceeded | `F0003` | Parameter limit 200 |
| `E2900` | Validate deployment file parameters are valid against template parameters | `out-of-scope` | CLI deployment parameters |
| `E3009` | Check CloudFormation init configuration | `out-of-scope` | CFN init configuration (metadata) |
| `E3028` | Validate the metadata section of a resource | `out-of-scope` | Resource metadata section (rarely used) |
| `E3043` | Validate parameters for in a nested stack | `out-of-scope` | Nested stack parameters (runtime-only) |
| `E6002` | Outputs have required properties | `F0040` | Output Value required |
| `E6010` | Output limit not exceeded | `F0004` | Output limit 200 |
| `E7010` | Max number of properties for Mappings | `F0008` | Mappings limit 200 |
| `W1040` | Validate the values that come from a Fn::ToJsonString function | `F3012+W9003` | Fn::ToJsonString resolved values |
| `W2030` | Check if parameters have a valid value | `W1030` | Parameter Default/AllowedValues vs property enum |
| `W2031` | Check if parameters have a valid value based on an allowed pattern | `W1030` | Parameter Default/AllowedValues vs property pattern |
| `W3034` | Check if parameter values are between min and max | `W1030` | Parameter Default/AllowedValues vs property numeric range |
| `W4001` | Metadata Interface parameters exist | `out-of-scope` | Metadata Interface parameters |
| `W4005` | Validate cfnlint configuration in the Metadata | `out-of-scope` | cfn-lint metadata config |
| `W6001` | Check Outputs using ImportValue | `out-of-scope` | Output ImportValue usage (cfn-lint checks cross-stack references) |

## 8. Source emission checks

Static regex scan of `.rs` and `.rego` files for rule ID usage.

**Unregistered IDs:** none ✅

**Rego severity mismatches:** none ✅

### Dual-use rule IDs (13)

Same rule ID emitted with semantically different messages.

**`E3013`** - registry: "CloudFront Aliases"

- Cluster 1 (1 sites): "CloudFront alias '{}' has wildcard in invalid position"
- Cluster 2 (1 sites): "CloudFront alias '{}' is not a valid domain name"

**`E3016`** - registry: "Check UpdatePolicy values for Resources"

- Cluster 1 (1 sites): "UpdatePolicy is not supported on resource type '{}'"
- Cluster 2 (1 sites): "{} is not of type 'object'"

**`E3029`** - registry: "Validate Route53 record set aliases"

- Cluster 1 (1 sites): "TTL must not be set when AliasTarget is specified"
- Cluster 2 (1 sites): "AliasTarget cannot be used with record type '{}'"

**`E3048`** - registry: "Validate ECS Fargate tasks have required properties and values"

- Cluster 1 (4 sites): "Fargate requires NetworkMode to be specified as 'awsvpc'"
- Cluster 2 (1 sites): "Fargate Cpu value {} is not valid. Valid sizes are {} CPU units or {} vCPU."
- Cluster 3 (2 sites): "Fargate does not support PlacementConstraints"

**`E3671`** - registry: "Validate block device mapping configuration"

- Cluster 1 (1 sites): "'Iops' is a required property when 'VolumeType' has a value of '{}'"
- Cluster 2 (1 sites): "{} is less than the minimum of {}"
- Cluster 3 (1 sites): "{} is greater than the maximum of {}"

**`E3701`** - registry: "Validate input and output artifact names are used properly"

- Cluster 1 (1 sites): "Duplicate OutputArtifact name '{}'"
- Cluster 2 (1 sites): "InputArtifact '{}' in stage '{}' action '{}' does not reference a previously def"

**`F0050`** - registry: "Mapping must have valid 3-level structure"

- Cluster 1 (2 sites): "Mapping '{}' must be a map"
- Cluster 2 (2 sites): "Mapping '{}' has {} top-level keys, maximum is 200"

**`F1020`** - registry: "Ref/GetAtt target must exist"

- Cluster 1 (1 sites): "Fn::GetAtt references non-existent resource '{}'"
- Cluster 2 (1 sites): "'{}' is not one of {}"

**`F2015`** - registry: "Default value is within parameter constraints"

- Cluster 1 (3 sites): "Parameter '{}' Default length {} is less than MinLength {}"
- Cluster 2 (1 sites): "Parameter '{}' Default {} exceeds MaxValue {}"

**`F6101`** - registry: "Output value must be a string"

- Cluster 1 (1 sites): "Fn::Sub variable '${{{}}}' does not reference a valid resource, parameter, or ps"
- Cluster 2 (1 sites): "GetAtt '{}.{}' references a resource that does not exist"
- Cluster 3 (1 sites): "'{}' is not one of {}"
- Cluster 4 (1 sites): "Output '{}': GetAtt '{}.{}' returns type '{}', not 'string'"

**`W1028`** - registry: "Check Fn::If has a path that cannot be reached"

- Cluster 1 (1 sites): "['Fn::If', 1] is not reachable. When setting condition '{}' to True"
- Cluster 2 (1 sites): "['Fn::If', 2] is not reachable. {}"

**`W1030`** - registry: "Validate the values that come from a Ref function"

- Cluster 1 (2 sites): "{{'Ref': '{}'}} is not a 'AWS::EC2::Image.Id' when 'Ref' is resolved"
- Cluster 2 (1 sites): "{{'Ref': '{}'}} is not a 'ipv4-network' when 'Ref' is resolved"

**`W2501`** - registry: "Check if Password Properties are correctly configured"

- Cluster 1 (2 sites): "Password should use a secure dynamic reference for Resources/{}/Properties/{}"
- Cluster 2 (1 sites): "Property '{}' should not be a hardcoded string - use a parameter with NoEcho or "
- Cluster 3 (1 sites): "Parameter {} used as {}, therefore NoEcho should be True"

**Engine source parity:** CEL and Rego emit the same rule IDs ✅

_Scanned 293 CEL sites (233 IDs), 356 Rego sites (233 IDs)._

## Appendix: full rule inventory

| ID | Severity | Category | Registry origin | True origin | Description |
|----|----------|----------|-----------------|-------------|-------------|
| `E0001` | Error | Structure | CfnLint | CfnLint | SAM (AWS::Serverless) transform would reject the template |
| `E1002` | Error | Structure | CfnLint | CfnLint | Validate if a template size is too large |
| `E1005` | Error | Structure | CfnLint | CfnLint | Validate Transform configuration |
| `E1011` | Error | Intrinsic | Schema ⚠ | CfnLint | Fn::FindInMap operands must be strings or one of Ref/Fn::FindInMap |
| `E1015` | Error | Intrinsic | Schema ⚠ | CfnLint | GetAz validation of parameters |
| `E1016` | Error | Intrinsic | Schema ⚠ | CfnLint | ImportValue validation of parameters |
| `E1017` | Error | Intrinsic | Schema ⚠ | CfnLint | Fn::Select requires exactly two operands and a list source |
| `E1018` | Error | Intrinsic | Schema ⚠ | CfnLint | Fn::Split source must be a string or a string-producing intrinsic |
| `E1019` | Error | Intrinsic | Schema ⚠ | CfnLint | Fn::Sub variable map values must be strings or string-producing intrinsics |
| `E1021` | Error | Intrinsic | Schema ⚠ | CfnLint | Fn::Base64 argument must be a string or a string-producing intrinsic |
| `E1022` | Error | Intrinsic | Schema ⚠ | CfnLint | Fn::Join requires a string delimiter and a list of strings or string-producing intrinsics |
| `E1024` | Error | Intrinsic | Schema ⚠ | CfnLint | Fn::Cidr requires a CIDR-format ipBlock string and integer count/cidrBits |
| `E1027` | Error | Intrinsic | CfnLint | CfnLint | Check dynamic references secure strings are in supported locations |
| `E1028` | Error | Intrinsic | Schema ⚠ | CfnLint | Fn::If condition must exist in Conditions section |
| `E1029` | Error | Intrinsic | CfnLint | CfnLint | Substitution variable ${X} requires Fn::Sub |
| `E1030` | Error | Intrinsic | Schema ⚠ | CfnLint | Fn::Length argument must be an array or a list-producing function |
| `E1031` | Error | Intrinsic | Schema ⚠ | CfnLint | Fn::ToJsonString argument must be a non-empty array/object or a supported function |
| `E1033` | Error | Intrinsic | Schema ⚠ | CfnLint | GetStackOutput validation of parameters |
| `E1040` | Error | Intrinsic | CfnLint | CfnLint | Check if GetAtt matches destination format |
| `E1041` | Error | Intrinsic | CfnLint | CfnLint | Check if Ref matches destination format |
| `E1050` | Error | Intrinsic | CfnLint | CfnLint | Dynamic reference must match the SSM, ssm-secure, or Secrets Manager format |
| `E1051` | Error | Intrinsic | CfnLint | CfnLint | Validate dynamic references to secrets manager are only in resource properties |
| `E1052` | Error | Intrinsic | CfnLint | CfnLint | Validate dynamic references to SSM are in a valid location |
| `E1103` | Error | Intrinsic | CfnLint | CfnLint | Validate the format of a value |
| `E1150` | Error | Intrinsic | CfnLint | CfnLint | Validate security group format |
| `E1151` | Error | Intrinsic | CfnLint | CfnLint | Validate VPC id format |
| `E1152` | Error | Intrinsic | CfnLint | CfnLint | Validate AMI id format |
| `E1153` | Error | Intrinsic | CfnLint | CfnLint | Validate security group name |
| `E1154` | Error | Intrinsic | CfnLint | CfnLint | Validate VPC subnet id format |
| `E1155` | Error | Intrinsic | CfnLint | CfnLint | Validate CloudWatch logs group name |
| `E1156` | Error | Intrinsic | CfnLint | CfnLint | Validate IAM role ARN format |
| `E1165` | Error | Intrinsic | CfnLint | CfnLint | Validate IAM role name format |
| `E2001` | Error | Parameter | CfnLint | CfnLint | Parameters have appropriate properties |
| `E2504` | Error | Resource | Engine | Engine | FIFO queue name must end with .fifo |
| `E2529` | Error | Resource | CfnLint | CfnLint | Check for SubscriptionFilters beyond 2 attachments to a CloudWatch Log Group |
| `E2530` | Error | Resource | CfnLint | CfnLint | SnapStart supports the configured runtime |
| `E2531` | Error | Deprecation | CfnLint | CfnLint | Check if Lambda Function Runtimes are blocked for create |
| `E2533` | Error | Deprecation | CfnLint | CfnLint | Check if Lambda Function Runtimes are updatable |
| `E3001` | Error | Resource | CfnLint | CfnLint | Basic CloudFormation Resource Check |
| `E3002` | Error | Schema | CfnLint | CfnLint | Resource properties are invalid |
| `E3003` | Error | Resource | CfnLint | CfnLint | Required Resource properties are missing |
| `E3005` | Error | Reference | CfnLint | CfnLint | Check DependsOn values for Resources |
| `E3010` | Error | Resource | CfnLint | CfnLint | Resource limit not exceeded |
| `E3011` | Error | Resource | CfnLint | CfnLint | Check property names in Resources |
| `E3012` | Error | Schema | CfnLint | CfnLint | Check resource properties values |
| `E3013` | Error | Resource | CfnLint | CfnLint | CloudFront Aliases |
| `E3016` | Error | Resource | CfnLint | CfnLint | Check UpdatePolicy values for Resources |
| `E3019` | Error | Resource | CfnLint | CfnLint | Validate that all resources have unique primary identifiers |
| `E3022` | Error | Resource | CfnLint | CfnLint | Resource SubnetRouteTableAssociation Properties |
| `E3023` | Error | Resource | CfnLint | CfnLint | Validate Route53 RecordSets |
| `E3024` | Error | Resource | CfnLint | CfnLint | Validate tag configuration |
| `E3025` | Error | Resource | CfnLint | CfnLint | Validates RDS DB Instance Class |
| `E3026` | Error | Resource | CfnLint | CfnLint | Check Elastic Cache Redis Cluster settings |
| `E3027` | Error | Resource | CfnLint | CfnLint | Validate AWS Event ScheduleExpression format |
| `E3029` | Error | Resource | CfnLint | CfnLint | Validate Route53 record set aliases |
| `E3031` | Error | Schema | CfnLint | CfnLint | Check if property values adhere to a specific pattern |
| `E3032` | Error | Schema | CfnLint | CfnLint | Check if an array has between min and max number of values |
| `E3033` | Error | Schema | CfnLint | CfnLint | Check if a string has between min and max number of characters |
| `E3034` | Error | Schema | CfnLint | CfnLint | Check if a number is between min and max |
| `E3038` | Error | Structure | CfnLint | CfnLint | Check if Serverless Resources have Serverless Transform |
| `E3039` | Error | Resource | CfnLint | CfnLint | AttributeDefinitions / KeySchemas mismatch |
| `E3040` | Error | Schema | CfnLint | CfnLint | Read only property should not be specified |
| `E3041` | Error | Resource | CfnLint | CfnLint | RecordSet HostedZoneName is a superdomain of or equal to Name |
| `E3042` | Error | Resource | CfnLint | CfnLint | Validate at least one essential container is specified |
| `E3044` | Error | Resource | CfnLint | CfnLint | ECS service using FARGATE or EXTERNAL cannot use DAEMON scheduling |
| `E3045` | Error | Resource | CfnLint | CfnLint | Validate AccessControl are set with OwnershipControls |
| `E3046` | Error | Resource | CfnLint | CfnLint | ECS container awslogs log driver requires Options with awslogs-group and awslogs-region |
| `E3047` | Error | Resource | CfnLint | CfnLint | Validate ECS Fargate tasks have the right combination of CPU and memory |
| `E3048` | Error | Resource | CfnLint | CfnLint | Validate ECS Fargate tasks have required properties and values |
| `E3050` | Error | Resource | CfnLint | CfnLint | Check if REFing to a IAM resource with path set |
| `E3051` | Error | Resource | CfnLint | CfnLint | Validate the structure of a SSM document |
| `E3052` | Error | Resource | CfnLint | CfnLint | Validate ECS service requires NetworkConfiguration |
| `E3053` | Error | Resource | CfnLint | CfnLint | Validate ECS task definition has correct values for HostPort |
| `E3054` | Error | Resource | CfnLint | CfnLint | Validate ECS service using Fargate uses TaskDefinition that allows Fargate |
| `E3055` | Error | Resource | CfnLint | CfnLint | Check CreationPolicy values for Resources |
| `E3057` | Error | Resource | CfnLint | CfnLint | Validate that CloudFront TargetOriginId is a specified Origin |
| `E3059` | Error | Resource | CfnLint | CfnLint | Validate subnet CIDRs are within the CIDRs of the VPC |
| `E3060` | Error | Resource | CfnLint | CfnLint | Validate subnet CIDRs do not overlap with other subnets |
| `E3061` | Error | Resource | CfnLint | CfnLint | Validate the days for tierings in IntelligentTieringConfigurations |
| `E3062` | Error | Resource | CfnLint | CfnLint | Validates RDS DB Instance Class based on Engine and EngineVersion |
| `E3063` | Error | Resource | CfnLint | CfnLint | GuardDuty detectors cannot specify both DataSources and Features |
| `E3501` | Error | Resource | CfnLint | CfnLint | Validate SQS queue properties are valid |
| `E3502` | Error | Resource | CfnLint | CfnLint | Validate SQS DLQ queues are the same type |
| `E3503` | Error | Resource | CfnLint | CfnLint | ACM certificate ValidationDomain must be the DomainName or a superdomain of it |
| `E3504` | Error | Resource | CfnLint | CfnLint | Check minimum 90 period is met between BackupPlan cold and delete |
| `E3505` | Error | Resource | CfnLint | CfnLint | Validate SQS VisibilityTimeout is greater than a function's Timeout |
| `E3510` | Error | Resource | CfnLint | CfnLint | Validate identity based IAM policies |
| `E3512` | Error | Resource | CfnLint | CfnLint | Validate resource based IAM policies |
| `E3513` | Error | Resource | CfnLint | CfnLint | Validate ECR repository policy |
| `E3530` | Error | Resource | CfnLint | CfnLint | Validate IAM trust policies |
| `E3601` | Error | Resource | CfnLint | CfnLint | Validate the structure of a StateMachine definition |
| `E3615` | Error | Resource | CfnLint | CfnLint | CloudWatch alarm Period must be 10, 20, 30, 60, or a multiple of 60 seconds |
| `E3617` | Error | Resource | CfnLint | CfnLint | Validate ManagedBlockchain instance type |
| `E3620` | Error | Resource | CfnLint | CfnLint | Validate a DocDB DB Instance class |
| `E3621` | Error | Resource | CfnLint | CfnLint | Validate the instance types for AppStream Fleet |
| `E3628` | Error | Resource | CfnLint | CfnLint | Validate EC2 instance types based on region |
| `E3633` | Error | Resource | CfnLint | CfnLint | Lambda event source mapping for a stream source requires StartingPosition |
| `E3634` | Error | Resource | CfnLint | CfnLint | Lambda event source mapping for an SQS queue must not set StartingPosition |
| `E3635` | Error | Resource | CfnLint | CfnLint | Validate Neptune DB instance class |
| `E3636` | Error | Resource | CfnLint | CfnLint | Validate CodeBuild projects using S3 also have Location |
| `E3638` | Error | Resource | CfnLint | CfnLint | DynamoDB table with PAY_PER_REQUEST billing must keep ProvisionedThroughput capacity units at 0 |
| `E3639` | Error | Resource | CfnLint | CfnLint | Validate DynamoDB table ProvisionedThroughput is set when BillingMode is PROVISIONED |
| `E3640` | Error | Resource | CfnLint | CfnLint | Validate SageMaker processing instance types based on region |
| `E3641` | Error | Resource | CfnLint | CfnLint | Validate GameLift Fleet EC2 instance type |
| `E3642` | Error | Resource | CfnLint | CfnLint | Validate SageMaker hosting instance types based on region |
| `E3643` | Error | Resource | CfnLint | CfnLint | Validate SageMaker transform instance types based on region |
| `E3644` | Error | Resource | CfnLint | CfnLint | Validate SageMaker cluster instance types based on region |
| `E3647` | Error | Resource | CfnLint | CfnLint | Validate ElastiCache cluster cache node type |
| `E3652` | Error | Resource | CfnLint | CfnLint | Validate Elasticsearch domain cluster instance |
| `E3653` | Error | Resource | CfnLint | CfnLint | Validate OpenSearch domain cluster instance type |
| `E3660` | Error | Resource | CfnLint | CfnLint | RestApi requires a name when not using an OpenAPI specification |
| `E3661` | Error | Resource | CfnLint | CfnLint | Route 53 CLOUDWATCH_METRIC health check requires AlarmIdentifier |
| `E3663` | Error | Resource | CfnLint | CfnLint | Validate Lambda environment variable names aren't reserved |
| `E3667` | Error | Resource | CfnLint | CfnLint | Validate Redshift cluster node type |
| `E3670` | Error | Resource | CfnLint | CfnLint | Validate the instance types for an AmazonMQ Broker |
| `E3671` | Error | Resource | CfnLint | CfnLint | Validate block device mapping configuration |
| `E3672` | Error | Resource | CfnLint | CfnLint | Validate the cluster node type for a DAX Cluster |
| `E3674` | Error | Resource | CfnLint | CfnLint | EC2 instance with PrivateIpAddress must not set a network interface PrivateIpAddress or a primary private IP |
| `E3675` | Error | Resource | CfnLint | CfnLint | Validate EMR cluster instance type |
| `E3676` | Error | Resource | CfnLint | CfnLint | Validate ELBv2 protocols that require certificates have a certificate specified |
| `E3677` | Error | Resource | CfnLint | CfnLint | Lambda ZipFile requires nodejs or python runtime |
| `E3678` | Error | Resource | CfnLint | CfnLint | Lambda function with inline ZipFile code requires Runtime |
| `E3679` | Error | Resource | CfnLint | CfnLint | Validate ELB protocols that require certificates have a certificate specified |
| `E3680` | Error | Resource | CfnLint | CfnLint | Application load balancers require at least 2 subnets |
| `E3681` | Error | Resource | CfnLint | CfnLint | ELBv2 target group Port, Protocol and VpcId are required for non-lambda target types and not allowed for lambda targets |
| `E3682` | Error | Resource | CfnLint | CfnLint | RDS Aurora DB instance must not set AllocatedStorage, CopyTagsToSnapshot, DeletionProtection, EnableIAMDatabaseAuthentication or MasterUserPassword |
| `E3683` | Error | Resource | CfnLint | CfnLint | ELBv2 target group using the GENEVE protocol must use port 6081 |
| `E3684` | Error | Resource | CfnLint | CfnLint | ELBv2 target group Matcher and ProtocolVersion require an HTTP or HTTPS health check protocol |
| `E3685` | Error | Resource | CfnLint | CfnLint | Container image functions cannot use Handler, Runtime, or Layers |
| `E3686` | Error | Resource | CfnLint | CfnLint | RDS DB cluster ScalingConfiguration and ServerlessV2ScalingConfiguration must match the EngineMode |
| `E3687` | Error | Resource | CfnLint | CfnLint | Validate to and from ports based on the protocol |
| `E3688` | Error | Resource | CfnLint | CfnLint | EC2 security group rule FromPort and ToPort must both be -1 when either is -1 |
| `E3689` | Error | Resource | CfnLint | CfnLint | RDS DB cluster MonitoringRoleArn and a MonitoringInterval greater than 0 must be specified together |
| `E3690` | Error | Schema | CfnLint | CfnLint | RDS DB cluster Engine and EngineVersion must be a supported engine and version combination |
| `E3691` | Error | Schema | CfnLint | CfnLint | RDS DB instance Engine and EngineVersion must be a supported engine and version combination |
| `E3692` | Error | Resource | CfnLint | CfnLint | RDS Multi-AZ DB cluster requires AllocatedStorage and either Iops or gp3 storage |
| `E3693` | Error | Resource | CfnLint | CfnLint | RDS Aurora DB cluster must not set AllocatedStorage, DBClusterInstanceClass, Iops or PubliclyAccessible |
| `E3694` | Error | Resource | CfnLint | CfnLint | Validates RDS DB Cluster instance class |
| `E3695` | Error | Schema | CfnLint | CfnLint | ElastiCache cache cluster Engine and EngineVersion must be a supported engine and version combination |
| `E3696` | Error | Resource | CfnLint | CfnLint | Lambda log levels are not supported with text log format |
| `E3697` | Error | Resource | CfnLint | CfnLint | Lambda function environment variables must not exceed 4 KB in total |
| `E3698` | Error | Resource | CfnLint | CfnLint | API Gateway Stage and Deployment must use the same RestApi |
| `E3699` | Error | Resource | CfnLint | CfnLint | API Gateway Method and Authorizer must use the same RestApi |
| `E3700` | Error | Resource | CfnLint | CfnLint | Validate CodePipeline Source actions are only in the first stage |
| `E3701` | Error | Resource | CfnLint | CfnLint | Validate input and output artifact names are used properly |
| `E3702` | Error | Resource | CfnLint | CfnLint | Validate the number of input and output artifacts in a CodePipeline |
| `E3703` | Error | Resource | CfnLint | CfnLint | Validate the configuration of a pipeline action |
| `E3704` | Error | Resource | CfnLint | CfnLint | Validate TransitEncryptionEnabled is set when using Valkey engine |
| `E3705` | Error | Resource | CfnLint | CfnLint | Validate SQS FIFO queue EventSourceMapping BatchSize is at most 10 |
| `E3706` | Error | Resource | CfnLint | CfnLint | MaxSize must be greater than or equal to MinSize |
| `E3707` | Error | Resource | CfnLint | CfnLint | Validate RDS DBInstance Engine matches DBCluster Engine |
| `E3708` | Error | Resource | CfnLint | CfnLint | API Gateway Method AuthorizationType must match Authorizer Type |
| `E3709` | Error | Resource | CfnLint | CfnLint | RDS DB instance StorageEncrypted must match the storage encryption of its DB cluster |
| `E3710` | Error | Deprecation | CfnLint | CfnLint | Resource type is from a service that has been shut down |
| `E3711` | Error | Resource | CfnLint | CfnLint | Listener rules cannot forward to target groups that use the GENEVE protocol |
| `E3712` | Error | Resource | CfnLint | CfnLint | Target tracking scaling policies require an Auto Scaling group with MaxSize greater than MinSize |
| `E3713` | Error | Resource | CfnLint | CfnLint | ECS services that run tasks on Fargate, by launch type or capacity provider strategy, require Fargate-supported container log drivers |
| `E3714` | Error | Resource | CfnLint | CfnLint | Launch template security groups must be in the VPC of the template's network interface subnets |
| `E3715` | Error | Resource | CfnLint | CfnLint | VirtualName must use ephemeral device format when Ebs is absent |
| `E3716` | Error | Resource | CfnLint | CfnLint | Lambda function layer ARNs must not exceed the maximum length for their partition and Region |
| `E3717` | Error | Resource | CfnLint | CfnLint | Lambda function Timeout may exceed 1800 seconds only with CapacityProviderConfig |
| `E3718` | Error | Resource | CfnLint | CfnLint | API Gateway TOKEN and REQUEST authorizers must keep AuthorizerResultTtlInSeconds within 0 to 3600 |
| `E3719` | Error | Resource | CfnLint | CfnLint | RDS DB instances on non-Aurora engines must keep BackupRetentionPeriod at most 35 days |
| `E3720` | Error | Resource | CfnLint | CfnLint | RDS DB instances with KmsKeyId must set StorageEncrypted to true for non-custom engines |
| `E3721` | Error | Resource | CfnLint | CfnLint | RDS DB instance ReplicaMode must be 'mounted' or 'open-read-only' for Oracle and Db2 engines |
| `E3722` | Error | Resource | CfnLint | CfnLint | CloudFront cache behavior ForwardedValues Cookies Forward must be 'all', 'none', or 'whitelist' when no cache policy is used |
| `E3723` | Error | Resource | CfnLint | CfnLint | API Gateway Stage method setting ResourcePath must start with '/' when a setting is configured |
| `E3725` | Error | Resource | CfnLint | CfnLint | FSx file system StorageCapacity must stay within the range its FileSystemType supports |
| `E5001` | Error | Structure | CfnLint | CfnLint | Check that Modules resources are valid |
| `E6001` | Error | Structure | CfnLint | CfnLint | Outputs have appropriate properties |
| `E6003` | Error | Structure | CfnLint | CfnLint | Outputs section must be an object of named output definitions |
| `E6005` | Error | Structure | Schema ⚠ | CfnLint | Condition referenced by an output must exist in the Conditions section |
| `E7001` | Error | Structure | CfnLint | CfnLint | Mappings are appropriately configured |
| `E8001` | Error | Structure | Schema ⚠ | CfnLint | Conditions section must have valid structure |
| `E8002` | Error | Structure | Schema ⚠ | CfnLint | Condition referenced by resource is not defined |
| `E8003` | Error | Intrinsic | Schema ⚠ | CfnLint | Fn::Equals must take exactly two scalar operands |
| `E8004` | Error | Intrinsic | Schema ⚠ | CfnLint | Fn::And must take between 2 and 10 boolean conditions |
| `E8005` | Error | Intrinsic | Schema ⚠ | CfnLint | Fn::Not must take exactly one boolean condition |
| `E8006` | Error | Intrinsic | Schema ⚠ | CfnLint | Fn::Or must take between 2 and 10 boolean conditions |
| `E8007` | Error | Intrinsic | Schema ⚠ | CfnLint | Condition function value must be a string referencing a defined condition |
| `E9002` | Error | Resource | Engine | Engine | SecurityGroup FromPort must be <= ToPort for the TCP and UDP protocols |
| `E9003` | Error | Intrinsic | CfnLint | CfnLint | GetAtt return type may not match usage context |
| `E9004` | Error | Intrinsic | Schema ⚠ | CfnLint | GetAtt attribute must exist on target resource type |
| `E9014` | Error | Resource | Engine | Engine | EventBridge rule and archive EventPattern must use valid matchers |
| `E9015` | Error | Resource | Engine | Engine | S3 bucket and directory bucket lifecycle rule ObjectSizeLessThan must be greater than ObjectSizeGreaterThan |
| `E9016` | Error | Resource | Engine | Engine | S3 lifecycle transitions must reach each storage class after the classes above it |
| `E9017` | Error | Resource | Engine | Engine | S3 lifecycle transitions must keep objects in a class for its minimum storage duration |
| `E9018` | Error | Resource | Engine | Engine | S3 Storage Lens group object age and size ranges must not be empty |
| `E9019` | Error | Resource | Engine | Engine | S3 Intelligent-Tiering DEEP_ARCHIVE_ACCESS days must be greater than ARCHIVE_ACCESS days |
| `E9020` | Error | Resource | Engine | Engine | S3 replication destination bucket in the template must have versioning enabled |
| `E9021` | Error | Resource | Engine | Engine | S3 lifecycle rule transitions must not use the same storage class more than once |
| `E9022` | Error | Resource | Engine | Engine | S3 lifecycle rule tag filter keys must be unique within the rule |
| `E9023` | Error | Resource | Engine | Engine | S3 lifecycle rule ids must be unique within the bucket |
| `E9024` | Error | Resource | Engine | Engine | CloudWatch Omni dashboard Body must be a JSON object whose only top-level member is a panels array |
| `E9101` | Error | Intrinsic | Schema ⚠ | Engine | Invalid nesting of intrinsic functions |
| `E9106` | Error | Structure | Schema ⚠ | Engine | Circular dependency in condition definitions |
| `F0000` | Fatal | Structure | Schema | Schema | Duplicate key in template |
| `F0001` | Fatal | Structure | Schema | Schema | Resources section must exist and be non-empty |
| `F0002` | Fatal | Structure | Schema | Schema | AWSTemplateFormatVersion must be 2010-09-09 |
| `F0003` | Fatal | Structure | Schema | Schema | Maximum 200 parameters |
| `F0004` | Fatal | Structure | Schema | Schema | Maximum 200 outputs |
| `F0005` | Fatal | Structure | Schema | Schema | Top-level keys must be valid section names |
| `F0006` | Fatal | Structure | Schema | Schema | Logical IDs must be alphanumeric |
| `F0007` | Fatal | Structure | Schema | Schema | Maximum 500 resources |
| `F0008` | Fatal | Structure | Schema | Schema | Maximum 200 mappings |
| `F0009` | Fatal | Structure | Schema | Schema | Maximum 200 conditions |
| `F0010` | Fatal | Intrinsic | Schema | Schema | Fn::Sub second argument must be a map |
| `F0011` | Fatal | Structure | Schema | Schema | Description exceeds maximum 1024 characters |
| `F0013` | Fatal | Intrinsic | Schema | Schema | Fn::If must have exactly 3 elements |
| `F0014` | Fatal | Intrinsic | Schema | Schema | Boolean condition function (Fn::Equals/Fn::And/Fn::Or/Fn::Not) has invalid structure |
| `F0015` | Fatal | Parameter | Schema | Schema | Default value must match parameter Type |
| `F0016` | Fatal | Parameter | Schema | Schema | AllowedValues entries must match parameter Type |
| `F0017` | Fatal | Structure | Schema | Schema | Mapping level must be a map |
| `F0018` | Fatal | Structure | Schema | Schema | UpdateReplacePolicy must be valid |
| `F0040` | Fatal | Structure | Schema | Schema | Output must have Value property |
| `F0050` | Fatal | Structure | Schema | Schema | Mapping must have valid 3-level structure |
| `F1004` | Fatal | Structure | Schema | Schema | Description must be a string |
| `F1010` | Fatal | Intrinsic | Schema | Schema | Ref target must exist |
| `F1012` | Fatal | Intrinsic | Schema | Schema | FindInMap map name must exist in Mappings |
| `F1018` | Fatal | Intrinsic | Schema | Schema | Sub variables must resolve |
| `F1020` | Fatal | Intrinsic | Schema | Schema | Ref/GetAtt target must exist |
| `F1030` | Fatal | Intrinsic | Schema | Schema | Fn::Length requires the AWS::LanguageExtensions transform |
| `F1031` | Fatal | Intrinsic | Schema | Schema | Fn::ToJsonString requires the AWS::LanguageExtensions transform |
| `F1032` | Fatal | Intrinsic | Schema | Schema | Fn::ForEach requires the AWS::LanguageExtensions transform |
| `F1050` | Fatal | Intrinsic | Schema | Schema | Select index must be non-negative |
| `F1101` | Fatal | Structure | Schema | Schema | Invalid YAML/JSON syntax |
| `F2002` | Fatal | Parameter | Schema | Schema | Parameter Type must be valid |
| `F2003` | Fatal | Parameter | Schema | Schema | Parameter name must be alphanumeric |
| `F2011` | Fatal | Parameter | Schema | Schema | Parameter name exceeds maximum length |
| `F2012` | Fatal | Parameter | Schema | Schema | Parameter Default must be in AllowedValues |
| `F2015` | Fatal | Parameter | Schema | Schema | Default value is within parameter constraints |
| `F3002` | Fatal | Schema | Schema | Schema | Additional properties are not allowed |
| `F3003` | Fatal | Schema | Schema | Schema | Required property missing |
| `F3004` | Fatal | Reference | Schema | Schema | Circular dependency detected |
| `F3006` | Fatal | Schema | Schema | Schema | AWS resource type must be recognized and available in the configured region |
| `F3007` | Fatal | Structure | Schema | Schema | Logical ID used as both parameter and resource |
| `F3012` | Fatal | Schema | Schema | Schema | Property type mismatch |
| `F3014` | Fatal | Schema | Schema | Schema | Exactly one of properties required (requiredXor) |
| `F3016` | Fatal | Structure | Schema | Schema | DeletionPolicy must be valid |
| `F3017` | Fatal | Schema | Schema | Schema | Value not valid under anyOf |
| `F3018` | Fatal | Schema | Schema | Schema | Value not valid under oneOf |
| `F3020` | Fatal | Schema | Schema | Schema | Mutually exclusive properties |
| `F3021` | Fatal | Schema | Schema | Schema | Dependent property required |
| `F3030` | Fatal | Schema | Schema | Schema | Value does not match the required constant |
| `F3031` | Fatal | Schema | Schema | Schema | Value does not match pattern |
| `F3032` | Fatal | Schema | Schema | Schema | Array item count out of bounds |
| `F3033` | Fatal | Schema | Schema | Schema | String length out of bounds |
| `F3034` | Fatal | Schema | Schema | Schema | Numeric value out of bounds |
| `F3037` | Fatal | Schema | Schema | Schema | Array items not unique |
| `F3058` | Fatal | Schema | Schema | Schema | One of properties required (requiredOr) |
| `F6004` | Fatal | Structure | Schema | Schema | Output name must be alphanumeric |
| `F6005` | Fatal | Structure | Schema | Schema | Output Export name validation |
| `F6011` | Fatal | Structure | Schema | Schema | Output name exceeds maximum length |
| `F6101` | Fatal | Structure | Schema | Schema | Output value must be a string |
| `F7002` | Fatal | Structure | Schema | Schema | Mapping name exceeds maximum length |
| `F8600` | Fatal | Structure | Schema | Schema | Rules section must be an object |
| `F8601` | Fatal | Structure | Schema | Schema | Rule must be an object |
| `F8603` | Fatal | Structure | Schema | Schema | Rule missing required Assertions property |
| `F8604` | Fatal | Structure | Schema | Schema | Rule Assertions must be an array |
| `F8605` | Fatal | Structure | Schema | Schema | Rule Assertions must not be empty |
| `F8606` | Fatal | Structure | Schema | Schema | Rule RuleCondition must be a condition function |
| `F8607` | Fatal | Structure | Schema | Schema | Rule assertion must be an object |
| `F8609` | Fatal | Structure | Schema | Schema | Rule assertion missing required Assert property |
| `F8610` | Fatal | Structure | Schema | Schema | Rule assertion Assert must be a condition function |
| `F8611` | Fatal | Structure | Schema | Schema | Disallowed function in Rules section |
| `I1003` | Info | Structure | CfnLint | CfnLint | Validate if we are approaching the max size of a description |
| `I1022` | Info | Intrinsic | CfnLint | CfnLint | Use Sub instead of Join |
| `I2003` | Info | Structure | CfnLint | CfnLint | Validate AllowedPattern is a valid regex |
| `I2010` | Info | Structure | CfnLint | CfnLint | Parameter limit |
| `I2011` | Info | Structure | CfnLint | CfnLint | Parameter name limit |
| `I2530` | Info | BestPractice | CfnLint | CfnLint | Validate that SnapStart is configured for >= Java11 runtimes |
| `I3011` | Info | BestPractice | CfnLint | CfnLint | Check stateful resources have a set UpdateReplacePolicy/DeletionPolicy |
| `I3012` | Info | Structure | CfnLint | CfnLint | Resource name limit |
| `I3013` | Info | BestPractice | CfnLint | CfnLint | Check resources with auto expiring content have explicit retention period |
| `I3037` | Info | BestPractice | CfnLint | CfnLint | Check if a list that allows duplicates has any duplicates |
| `I3042` | Info | BestPractice | CfnLint | CfnLint | ARNs should use correctly placed Pseudo Parameters |
| `I3049` | Info | BestPractice | CfnLint | CfnLint | ELB target group relies on the default traffic-port health check for an ECS dynamic host port |
| `I3100` | Info | BestPractice | CfnLint | CfnLint | Checks for legacy instance type generations |
| `I3510` | Info | Security | CfnLint | CfnLint | Validate statement resources match the actions |
| `I4010` | Info | BestPractice | Engine ⚠ | CfnLint | Template or architecture-relevant resource has no Metadata Context block |
| `I6010` | Info | Structure | CfnLint | CfnLint | Output limit |
| `I6011` | Info | Structure | CfnLint | CfnLint | Output name limit |
| `I7002` | Info | Structure | CfnLint | CfnLint | Mapping name limit |
| `I7010` | Info | Structure | CfnLint | CfnLint | Mapping limit |
| `I9001` | Info | BestPractice | Engine | Engine | Create-only property updated triggers resource replacement |
| `I9003` | Info | BestPractice | Engine | Engine | Region-scoped values validated against all regions because no region was supplied |
| `I9040` | Info | BestPractice | Engine | Engine | Resource should have Tags |
| `W1001` | Warn | BestPractice | CfnLint | CfnLint | Ref/GetAtt to resource that is available when conditions are applied |
| `W1011` | Warn | Security | CfnLint | CfnLint | Instead of REFing a parameter for a secret use a dynamic reference |
| `W1019` | Warn | Intrinsic | CfnLint | CfnLint | Parameter in Fn::Sub variable map is not used in the template string |
| `W1020` | Warn | BestPractice | CfnLint | CfnLint | Sub isn't needed if it doesn't have a variable defined |
| `W1028` | Warn | BestPractice | CfnLint | CfnLint | Check Fn::If has a path that cannot be reached |
| `W1030` | Warn | BestPractice | CfnLint | CfnLint | Validate the values that come from a Ref function |
| `W1031` | Warn | BestPractice | CfnLint | CfnLint | Validate the values that come from a Fn::Sub function |
| `W1032` | Warn | BestPractice | CfnLint | CfnLint | Validate the values that come from a Fn::Join function |
| `W1033` | Warn | BestPractice | CfnLint | CfnLint | Validate the values that come from a Fn::Split function |
| `W1034` | Warn | BestPractice | CfnLint | CfnLint | Validate the values that come from a Fn::FindInMap function |
| `W1035` | Warn | BestPractice | CfnLint | CfnLint | Validate the values that come from a Fn::Select function |
| `W1036` | Warn | BestPractice | CfnLint | CfnLint | Validate the values that come from a Fn::GetAZs function |
| `W1051` | Warn | Intrinsic | CfnLint | CfnLint | Dynamic reference resolves secret value but property expects the secret ARN |
| `W1053` | Warn | BestPractice | CfnLint | CfnLint | Dynamic references should not contain spaces |
| `W1054` | Warn | Intrinsic | CfnLint | CfnLint | String value matches a pseudo parameter; use Ref instead |
| `W1100` | Warn | Structure | CfnLint | CfnLint | YAML merge key '<<' is not supported by CloudFormation |
| `W1102` | Warn | BestPractice | Engine | Engine | Invalid intrinsic function usage |
| `W1103` | Warn | Intrinsic | Engine | Engine(collision) | Unknown intrinsic function name |
| `W2001` | Warn | BestPractice | CfnLint | CfnLint | Check if Parameters are Used |
| `W2002` | Warn | BestPractice | CfnLint | CfnLint | Parameter type is not officially supported by CloudFormation |
| `W2010` | Warn | Security | CfnLint | CfnLint | NoEcho parameters are not masked when used in Metadata and Outputs |
| `W2501` | Warn | Security | CfnLint | CfnLint | Check if Password Properties are correctly configured |
| `W2502` | Warn | BestPractice | Engine | Engine | DependsOn conditional resource without matching condition |
| `W2503` | Warn | BestPractice | Engine | Engine | Resource references conditional resource with mutually exclusive condition |
| `W2506` | Warn | BestPractice | CfnLint | CfnLint | Check if ImageId Parameters have the correct type |
| `W2508` | Warn | Security | Engine | Engine | Security group allows open access to sensitive port |
| `W2509` | Warn | Security | Engine | Engine | Password parameter should have NoEcho |
| `W2511` | Warn | Security | CfnLint | CfnLint | Check IAM Resource Policies syntax |
| `W2512` | Warn | Security | Engine | Engine | IAM policy with NotAction |
| `W2530` | Warn | BestPractice | CfnLint | CfnLint | Validate that SnapStart is properly configured |
| `W2531` | Warn | Deprecation | CfnLint | CfnLint | Check if EOL Lambda Function Runtimes are used |
| `W2533` | Warn | BestPractice | CfnLint | CfnLint | Check required properties for Lambda if the deployment package is a .zip file |
| `W3002` | Warn | BestPractice | CfnLint | CfnLint | Warn when properties are configured to only work with the package command |
| `W3005` | Warn | BestPractice | CfnLint | CfnLint | Check obsolete DependsOn configuration for Resources |
| `W3010` | Warn | BestPractice | CfnLint | CfnLint | Availability zone properties should not be hardcoded |
| `W3011` | Warn | BestPractice | CfnLint | CfnLint | Check resources with UpdateReplacePolicy/DeletionPolicy have both |
| `W3030` | Warn | Schema | CfnLint | CfnLint | Value not in allowed enum |
| `W3037` | Warn | Security | CfnLint | CfnLint | Check IAM Permission configuration |
| `W3045` | Warn | Deprecation | CfnLint | CfnLint | Controlling access to an S3 bucket should be done with bucket policies |
| `W3049` | Warn | BestPractice | CfnLint | CfnLint | ELB target group health check uses a fixed port that will not follow an ECS dynamic host port |
| `W3660` | Warn | BestPractice | CfnLint | CfnLint | Validate if multiple resources are modifying a Rest API definition |
| `W3663` | Warn | Security | CfnLint | CfnLint | Validate SourceAccount is required property |
| `W3664` | Warn | BestPractice | CfnLint | CfnLint | Validate Lambda permission Principal matches SourceArn resource type |
| `W3671` | Warn | BestPractice | CfnLint | CfnLint | Iops is ignored for certain EBS volume types |
| `W3672` | Warn | BestPractice | CfnLint | CfnLint | EC2 launch template and Spot Fleet EBS volumes must keep Iops within the range their VolumeType supports |
| `W3687` | Warn | BestPractice | CfnLint | CfnLint | Validate that ports aren't specified for certain protocols |
| `W3688` | Warn | BestPractice | CfnLint | CfnLint | When restoring DBCluster certain properties are ignored |
| `W3689` | Warn | BestPractice | CfnLint | CfnLint | When using a source DB certain properties are ignored |
| `W3690` | Warn | Deprecation | CfnLint | CfnLint | RDS DB cluster EngineVersion is deprecated and cannot be used to create new DB clusters |
| `W3691` | Warn | Deprecation | CfnLint | CfnLint | RDS DB instance EngineVersion is deprecated and cannot be used to create new DB instances |
| `W3693` | Warn | BestPractice | CfnLint | CfnLint | Validate Aurora DB cluster configuration for ignored properties |
| `W3694` | Warn | BestPractice | CfnLint | CfnLint | SNS Subscription Endpoint should match Protocol |
| `W3696` | Warn | Deprecation | CfnLint | CfnLint | Resource type is from a service that is sunsetting |
| `W3697` | Warn | Deprecation | CfnLint | CfnLint | Resource type is from a service in maintenance mode |
| `W3698` | Warn | BestPractice | CfnLint | CfnLint | VirtualName is ignored when Ebs is specified |
| `W3702` | Warn | BestPractice | CfnLint | CfnLint | Lambda function layer ARNs must not name the awslayer pseudo-account |
| `W3703` | Warn | BestPractice | CfnLint | CfnLint | EC2 VPN gateway Type must be 'ipsec.1' |
| `W4011` | Warn | BestPractice | Engine ⚠ | CfnLint | Metadata Context block has no 'why' rationale and no low-confidence trust declaration |
| `W4012` | Warn | BestPractice | Engine ⚠ | CfnLint | Metadata Context block does not match the Metadata Context schema |
| `W7001` | Warn | BestPractice | CfnLint | CfnLint | Check if Mappings are Used |
| `W8001` | Warn | BestPractice | CfnLint | CfnLint | Check if Conditions are Used |
| `W8003` | Warn | BestPractice | CfnLint | CfnLint | Fn::Equals will always return true or false |
| `W8602` | Warn | BestPractice | Engine | Engine | Rule has unknown property |
| `W8608` | Warn | BestPractice | Engine | Engine | Rule assertion has unknown property |
| `W9002` | Warn | BestPractice | Engine | Engine | Hardcoded ARN property |
| `W9003` | Warn | BestPractice | CfnLint ⚠ | Engine | Property type coercion warning |
| `W9006` | Warn | BestPractice | Engine | Engine | String length estimation through Fn::Sub |
| `W9007` | Warn | BestPractice | Engine | Engine | Array items must be unique when required |
| `W9008` | Warn | Security | Engine | Engine | RDS instance should have StorageEncrypted |
| `W9009` | Warn | Deprecation | Engine | Engine | Resource type sunset or shutdown |
| `W9010` | Warn | Security | Engine | Engine | Hardcoded AMI ID |
| `W9011` | Warn | Security | Engine | Engine | RDS instance PubliclyAccessible is true |
| `W9012` | Warn | BestPractice | Engine | Engine | Provided pseudo-parameter override value is not a valid AWS value |
| `W9013` | Warn | Security | Engine | Engine | Hardcoded account ID in ARN |
| `W9052` | Warn | Structure | Engine | Engine | Deterministic validation budgets were exhausted; see report metadata for completeness impact |
| `W9053` | Warn | BestPractice | Engine | Engine | Conditions are semantically equivalent and can be consolidated |
| `W9054` | Warn | BestPractice | Engine | Engine | Write-only property referenced in output |


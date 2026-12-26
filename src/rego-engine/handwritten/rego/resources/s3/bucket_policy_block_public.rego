package resources

import rego.v1

# With BlockPublicPolicy, S3 rejects a bucket policy that grants access to
# everyone. A statement that allows every principal without a Condition is
# public whatever else it says; statements with a Condition are not judged
# because some condition keys make a statement non-public.
_s3_bucket_policy_statements(policy) := entries if {
    statements := input.resources[policy].properties.PolicyDocument.Statement
    is_array(statements)
    entries := [entry |
        some index, statement in statements
        entry := {"statement": statement, "path": sprintf("Properties.PolicyDocument.Statement.%d", [index])}
    ]
}

_s3_bucket_policy_statements(policy) := [{"statement": statement, "path": "Properties.PolicyDocument.Statement"}] if {
    statement := input.resources[policy].properties.PolicyDocument.Statement
    is_object(statement)
}

_s3_principal_is_everyone(principal) if principal == "*"

_s3_principal_is_everyone(principal) if principal.AWS == "*"

_s3_principal_is_everyone(principal) if {
    is_array(principal.AWS)
    "*" in principal.AWS
}

_s3_statement_is_public(statement) if {
    is_object(statement)
    statement.Effect == "Allow"
    not "Condition" in object.keys(statement)
    _s3_principal_is_everyone(statement.Principal)
}

_s3_is_true(value) if value == true

_s3_is_true(value) if {
    is_string(value)
    lower(value) == "true"
}

violation contains make_diag_at_source_conditional("E9032", "ERROR", policy,
    sprintf("%s.Principal", [entry.path]),
    sprintf("%s.Principal", [entry.path]),
    sprintf("The statement allows every principal without a Condition, but bucket '%s' sets BlockPublicPolicy; S3 rejects public bucket policies on it", [bucket]),
    "Grant access to specific principals, add a Condition that limits access, or set BlockPublicPolicy to false",
    conditions,
) if {
    cfn_rule_active("E9032")
    some policy in resources_of_type("AWS::S3::BucketPolicy")
    bucket := follow_ref(policy, "Properties.Bucket")
    bucket in resources_of_type("AWS::S3::Bucket")
    some entry in _s3_bucket_policy_statements(policy)
    _s3_statement_is_public(entry.statement)
    block_path := "Properties.PublicAccessBlockConfiguration.BlockPublicPolicy"
    some block in resolve_scenarios(bucket, block_path)
    not scenario_uses_unresolved_parameter(bucket, block_path, block.conditions)
    _s3_is_true(block.value)
    conditions := _scenario_conditions_provably_merged(policy, block.conditions, {})
}

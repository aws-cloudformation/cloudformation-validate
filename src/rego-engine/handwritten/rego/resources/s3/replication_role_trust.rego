package resources

import rego.v1

# S3 assumes the replication role for every object it copies, but does not
# check when the configuration is put that it can. A role in this template
# whose trust policy cannot admit s3.amazonaws.com deploys, and then every
# object fails to replicate. Judged only where replication runs: versioning
# and at least one rule are enabled, and every trust statement is literal.
_s3_trust_statements(role) := statements if {
    statements := input.resources[role].properties.AssumeRolePolicyDocument.Statement
    is_array(statements)
}

_s3_trust_statements(role) := [statement] if {
    statement := input.resources[role].properties.AssumeRolePolicyDocument.Statement
    is_object(statement)
}

_s3_string_values(value) := [value] if is_string(value)

_s3_string_values(value) := value if {
    is_array(value)
    every item in value {
        is_string(item)
    }
}

_s3_principal_excludes_s3(principal) if {
    is_object(principal)
    every key, value in principal {
        key in {"AWS", "Service", "Federated", "CanonicalUser"}
        values := _s3_string_values(value)
        every item in values {
            item != "*"
            lower(item) != "s3.amazonaws.com"
        }
    }
}

_s3_statement_excludes_s3(statement) if statement.Effect == "Deny"

_s3_statement_excludes_s3(statement) if {
    statement.Effect == "Allow"
    not "NotPrincipal" in object.keys(statement)
    _s3_principal_excludes_s3(statement.Principal)
}

_s3_role_excludes_s3(role) if {
    statements := _s3_trust_statements(role)
    every statement in statements {
        is_object(statement)
        _s3_statement_excludes_s3(statement)
    }
}

# Whether the status is Enabled in every scenario, so that judging it needs no
# condition witness.
_s3_status_always_enabled(name, path) if {
    scenarios := resolve_scenarios(name, path)
    count(scenarios) > 0
    every scenario in scenarios {
        scenario.value == "Enabled"
        not scenario_uses_unresolved_parameter(name, path, scenario.conditions)
    }
}

_s3_replication_rule_enabled(name) if {
    rules := input.resources[name].properties.ReplicationConfiguration.Rules
    is_array(rules)
    some index, _ in rules
    _s3_status_always_enabled(name, sprintf("Properties.ReplicationConfiguration.Rules.%d.Status", [index]))
}

violation contains make_diag_full("W9014", "WARN", name,
    "Properties.ReplicationConfiguration.Role",
    sprintf("Replication role '%s' does not trust s3.amazonaws.com; S3 cannot assume it, so every object fails to replicate", [role]),
    sprintf("Add s3.amazonaws.com to the Service principals of the AssumeRolePolicyDocument of '%s'", [role]),
    "") if {
    cfn_rule_active("W9014")
    some name in resources_of_type("AWS::S3::Bucket")
    _s3_status_always_enabled(name, "Properties.VersioningConfiguration.Status")
    _s3_replication_rule_enabled(name)
    role := follow_ref(name, "Properties.ReplicationConfiguration.Role")
    role in resources_of_type("AWS::IAM::Role")
    _s3_role_excludes_s3(role)
}

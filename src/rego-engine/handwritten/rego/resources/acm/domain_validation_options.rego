package resources

import rego.v1

# Domain names compare case-insensitively, so a parent domain written in a
# different case still contains the name.
_is_domain_or_subdomain(domain_name, parent_domain) if {
    lower(domain_name) == lower(parent_domain)
}

_is_domain_or_subdomain(domain_name, parent_domain) if {
    endswith(lower(domain_name), concat("", [".", lower(parent_domain)]))
}

# ACM sends validation email to addresses at the ValidationDomain, which must be
# the DomainName it validates or one of that name's parent domains in every
# reachable deployment.
violation contains make_diag_at_source_conditional("E3503", "ERROR", name,
    domain_name_path,
    source_path,
    sprintf("ValidationDomain '%s' must be DomainName '%s' or a superdomain of it", [validation_domain.value, domain_name.value]),
    "Set ValidationDomain to the DomainName or one of its parent domains",
    conditions,
) if {
    cfn_rule_active("E3503")
    some name in resources_of_type("AWS::CertificateManager::Certificate")
    options := input.resources[name].properties.DomainValidationOptions
    is_array(options)
    some option_index, _ in options
    domain_name_path := sprintf("Properties.DomainValidationOptions.%d.DomainName", [option_index])
    some domain_name in _literal_string_scenarios(name, domain_name_path)
    some validation_domain in _literal_string_scenarios(name, sprintf("Properties.DomainValidationOptions.%d.ValidationDomain", [option_index]))
    not _is_domain_or_subdomain(domain_name.value, validation_domain.value)
    conditions := _scenario_conditions_provably_merged(name, domain_name.conditions, validation_domain.conditions)
    source_path := scenario_source_path(name, domain_name_path, conditions)
}

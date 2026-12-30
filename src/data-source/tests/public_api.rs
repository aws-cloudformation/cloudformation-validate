use data_source::compiled_schema::{CompiledSchema, ConditionSchema, IfThenElse, PropSchema, compile_schema, keywords};
use serde_json::json;
use std::collections::BTreeMap;

fn condition_schema() -> ConditionSchema {
    ConditionSchema {
        properties: BTreeMap::new(),
        required: Vec::new(),
        absent: Vec::new(),
        prop_type: None,
        all_of: Vec::new(),
        any_of: Vec::new(),
        one_of: Vec::new(),
        not: None,
    }
}

fn property_schema() -> PropSchema {
    PropSchema {
        ref_name: None,
        prop_type: None,
        enum_values: Vec::new(),
        enum_case_insensitive: Vec::new(),
        not_enum: Vec::new(),
        const_value: None,
        pattern: None,
        minimum: None,
        maximum: None,
        exclusive_minimum: None,
        exclusive_maximum: None,
        multiple_of: None,
        min_length: None,
        max_length: None,
        min_items: None,
        max_items: None,
        unique_items: None,
        min_properties: None,
        max_properties: None,
        format: None,
        properties: BTreeMap::new(),
        required: Vec::new(),
        additional_properties: None,
        pattern_properties: BTreeMap::new(),
        items: None,
        all_of: Vec::new(),
        any_of: Vec::new(),
        one_of: Vec::new(),
        if_then_else: Vec::new(),
        dependent_required: BTreeMap::new(),
        dependent_excluded: BTreeMap::new(),
        required_or: Vec::new(),
        required_xor: Vec::new(),
    }
}

#[test]
fn published_schema_keyword_sets_remain_compatible() {
    assert_eq!(keywords::STRING_ARRAY_CONSTRAINTS, [keywords::REQUIRED, keywords::REQUIRED_OR, keywords::REQUIRED_XOR]);
    assert_eq!(
        keywords::UNREPRESENTED_VALIDATION_KEYWORDS,
        ["propertyNames", "contains", "minContains", "maxContains", "additionalItems", "unevaluatedProperties"]
    );
}

#[test]
fn published_schema_struct_literals_remain_source_compatible() {
    let _ = IfThenElse { condition: condition_schema(), then_schema: None, else_schema: None };
    let _ = property_schema();
    let _ = CompiledSchema {
        type_name: "AWS::Test::Resource".to_string(),
        properties: BTreeMap::new(),
        definitions: BTreeMap::new(),
        required: Vec::new(),
        additional_properties: None,
        read_only_properties: Vec::new(),
        write_only_properties: Vec::new(),
        create_only_properties: Vec::new(),
        deprecated_properties: Vec::new(),
        conditional_create_only_properties: Vec::new(),
        primary_identifier: Vec::new(),
        replacement_strategy: None,
        documentation_url: None,
        source_url: None,
        all_of: Vec::new(),
        any_of: Vec::new(),
        one_of: Vec::new(),
        if_then_else: Vec::new(),
        dependent_required: BTreeMap::new(),
        dependent_excluded: BTreeMap::new(),
        required_or: Vec::new(),
        required_xor: Vec::new(),
    };
}

#[test]
fn published_compiler_omits_internal_only_fields() {
    let compiled = compile_schema(
        "AWS::Test::Resource",
        &json!({
            "properties": {
                "Items": {"type": "array", "uniqueKeys": ["Name"]}
            },
            "if": {"required": ["Items"]},
            "then": {"required": ["Other"]}
        }),
    );
    let encoded = serde_json::to_value(compiled).unwrap();

    assert!(encoded.pointer("/properties/Items/unique_keys").is_none());
    assert!(encoded.pointer("/if_then_else/0/source").is_none());
    assert!(encoded.pointer("/if_then_else/0/diagnostic_rule").is_none());
    assert_eq!(encoded.pointer("/if_then_else/0/then_schema/required"), Some(&json!(["Other"])));
}

"""Smoke tests for the Python bindings.

Runs against the assembled package in ../generated (see run.sh), exercising the
public API end to end: engine construction, validation reports, engine parity,
the semantic model, the schema validator, custom rules, and error handling.
Standard library only - no test dependencies.
"""

import datetime
import json
import os
import tempfile
import unittest
from unittest import mock

import cloudformation_validate._native as native_loader
from cloudformation_validate import (
    DEFAULT_TEMPLATE_NAME,
    AdditionalSchemaSource,
    AwsCliCommand,
    AwsCliCommandValidationStatus,
    AwsCliOperationKind,
    AwsCliTemplateSource,
    CelEngine,
    CompositeEngine,
    CompositeEngineConfig,
    DetailLevel,
    EngineConfig,
    EntityType,
    ExternalRuleSource,
    LogicalIdFilter,
    RegoEngine,
    ReportStatus,
    RuleFilterConfig,
    RuleOrigin,
    SchemaValidator,
    Severity,
    TemplateContent,
    TemplateModel,
    ValidateConfig,
    ValidationError,
    file_to_additional_schema_source,
    version,
)

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
WORKSPACE = os.path.dirname(os.path.dirname(TESTS_DIR))
RESOURCES = os.path.join(WORKSPACE, "resources")
TEMPLATES = os.path.join(RESOURCES, "templates")
RULES_DIR = os.path.join(RESOURCES, "rules")

GOOD_TEMPLATE = os.path.join(TEMPLATES, "good", "minimal.yaml")

UNENCRYPTED_BUCKET = b"""
Resources:
  MyBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: my-test-bucket
"""

TEMPLATE_WITH_OVERLAY_PROPERTY = b"""
Resources:
  Function:
    Type: AWS::Lambda::Function
    Properties:
      Code:
        ZipFile: "exports.handler = async () => {};"
      Role: arn:aws:iam::123456789012:role/lambda-role
      Runtime: nodejs18.x
      Handler: index.handler
      TestForOverride: enabled
"""

LAMBDA_OVERLAY_SCHEMA = """{
  "typeName": "AWS::Lambda::Function",
  "properties": {"TestForOverride": {"type": "string"}}
}"""

OPEN_SSH_TEMPLATE = b"""
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  BucketSuffix:
    Type: String
    MinLength: 3
    MaxLength: 10
Resources:
  DataBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub "example-bucket-${BucketSuffix}"
  WebSecurityGroup:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: Allow inbound web traffic
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: 0.0.0.0/0
"""

OPEN_SSH_RULE_ID = "W2508"
BROKEN_REGO_RULE = ExternalRuleSource(name="broken.rego", content="not valid rego {{{")


def read_expected_version():
    expected_version_path = os.path.join(RESOURCES, "expected", "version.txt")
    with open(expected_version_path, encoding="utf-8") as f:
        expected_version = f.read().strip()
    if not expected_version:
        raise AssertionError(f"{expected_version_path} must not be empty")
    return expected_version


def load_rule(filename):
    with open(os.path.join(RULES_DIR, filename), encoding="utf-8") as f:
        return f.read()


def diagnostic_keys(report):
    return sorted((d.rule_id, d.severity.name, d.start_line, d.start_column) for d in report.diagnostics)


# Engines compile their rule sets at construction; build each once for the module.
REGO = RegoEngine()
CEL = CelEngine()
COMPOSITE = CompositeEngine()


class VersionTest(unittest.TestCase):
    def test_version_matches_expected_version_fixture(self):
        self.assertEqual(read_expected_version(), version())


class EngineConstructionTest(unittest.TestCase):
    def test_rego_engine_reports_name_rego(self):
        self.assertEqual("rego", REGO.engine_name())

    def test_cel_engine_reports_name_cel(self):
        self.assertEqual("cel", CEL.engine_name())


class ListRulesTest(unittest.TestCase):
    def test_rules_non_empty_and_sorted_by_id(self):
        for engine in (REGO, CEL, COMPOSITE):
            ids = [r.id for r in engine.list_rules()]
            self.assertTrue(ids, "rule list must not be empty")
            self.assertEqual(ids, sorted(ids), "rules must be sorted by id")

    def test_all_engines_list_identical_rules(self):
        rego_rules = [(r.id, r.severity.name, r.description) for r in REGO.list_rules()]
        cel_rules = [(r.id, r.severity.name, r.description) for r in CEL.list_rules()]
        composite_rules = [(r.id, r.severity.name, r.description) for r in COMPOSITE.list_rules()]
        self.assertEqual(rego_rules, cel_rules)
        self.assertEqual(rego_rules, composite_rules)


class SchemaValidatorTest(unittest.TestCase):
    def test_exposes_schemas_and_rules(self):
        sv = SchemaValidator()
        self.assertGreater(sv.schema_count(), 0)
        rules = sv.list_rules()
        self.assertTrue(rules, "schema validator must have rules")
        self.assertTrue(rules[0].id, "first rule must have an id")

    def test_validate_returns_diagnostics_list(self):
        diagnostics = SchemaValidator().validate(GOOD_TEMPLATE)
        self.assertIsInstance(diagnostics, list)


class ValidateTest(unittest.TestCase):
    def test_good_template_passes_all_engines(self):
        for engine in (REGO, CEL, COMPOSITE):
            report = engine.validate_template(GOOD_TEMPLATE)
            self.assertEqual(ReportStatus.OK, report.status)
            self.assertEqual(GOOD_TEMPLATE, report.file_path, engine.engine_name())
            errors = [d for d in report.diagnostics if d.severity in (Severity.ERROR, Severity.FATAL)]
            self.assertEqual([], errors, f"good template must have no errors via {engine.engine_name()}")

    def test_template_path_recorded_in_report(self):
        report = REGO.validate_template(GOOD_TEMPLATE)
        self.assertEqual(GOOD_TEMPLATE, report.file_path)

    def test_bytes_input_fires_diagnostics(self):
        report = REGO.validate_template(UNENCRYPTED_BUCKET)
        self.assertTrue(report.diagnostics, "unencrypted bucket template must produce diagnostics")

    def test_engines_agree_on_diagnostics(self):
        expected = diagnostic_keys(REGO.validate_template(UNENCRYPTED_BUCKET))
        self.assertTrue(expected, "the unencrypted bucket must produce built-in diagnostics")
        for engine in (CEL, COMPOSITE):
            self.assertEqual(
                expected,
                diagnostic_keys(engine.validate_template(UNENCRYPTED_BUCKET)),
                f"{engine.engine_name()} must produce the same diagnostics as rego",
            )

    def test_severity_level_filters_below_threshold(self):
        below_error = (Severity.WARN, Severity.INFO, Severity.DEBUG)
        unfiltered = REGO.validate_template(UNENCRYPTED_BUCKET)
        self.assertTrue(
            any(d.severity in below_error for d in unfiltered.diagnostics),
            "fixture must produce below-ERROR diagnostics",
        )

        config = ValidateConfig(severity_level=Severity.ERROR)
        report = REGO.validate_template(UNENCRYPTED_BUCKET, config)
        below = [d for d in report.diagnostics if d.severity in below_error]
        self.assertEqual([], below, "severity_level=ERROR must exclude WARN/INFO/DEBUG")

    def test_strict_promotes_warnings_to_errors_on_all_engines(self):
        lenient_config = ValidateConfig(severity_level=Severity.WARN)
        strict_config = ValidateConfig(severity_level=Severity.WARN, strict=True)

        for engine in (REGO, CEL, COMPOSITE):
            name = engine.engine_name()
            lenient = engine.validate_template(OPEN_SSH_TEMPLATE, lenient_config)
            strict = engine.validate_template(OPEN_SSH_TEMPLATE, strict_config)

            self.assertEqual(
                [(OPEN_SSH_RULE_ID, Severity.WARN)],
                [(d.rule_id, d.severity) for d in lenient.diagnostics],
                f"{name}: lenient diagnostics",
            )
            self.assertFalse(lenient.metadata.strict, f"{name}: metadata.strict without strict")
            self.assertEqual(
                [(OPEN_SSH_RULE_ID, Severity.ERROR)],
                [(d.rule_id, d.severity) for d in strict.diagnostics],
                f"{name}: strict diagnostics",
            )
            self.assertTrue(strict.metadata.strict, f"{name}: metadata.strict under strict")
            self.assertEqual(0, strict.metadata.counts.warnings, f"{name}: strict warning count")
            self.assertEqual(1, strict.metadata.counts.errors, f"{name}: strict error count")

    def test_report_counts_match_diagnostics(self):
        report = REGO.validate_template(UNENCRYPTED_BUCKET)
        counts = report.metadata.counts
        total = counts.fatal + counts.errors + counts.warnings + counts.informational + counts.debug
        self.assertEqual(len(report.diagnostics), total)

    def test_unparseable_template_reports_error_status(self):
        report = REGO.validate_template(b"not: a: valid: yaml: [")
        self.assertEqual(ReportStatus.ERROR, report.status)
        self.assertTrue(report.diagnostics, "parse failure must surface as a diagnostic")


class TemplateContentTest(unittest.TestCase):
    """In-memory templates (str or bytes wrapped in TemplateContent) validate exactly
    like the same template read from disk, with a caller-controlled report path."""

    IN_MEMORY_TEMPLATE = os.path.join(TEMPLATES, "bad", "invalid_deletion_policy.yaml")

    def _template_text(self) -> str:
        with open(self.IN_MEMORY_TEMPLATE, encoding="utf-8") as f:
            return f.read()

    def test_str_content_matches_file_on_every_engine(self):
        for engine in (REGO, CEL, COMPOSITE):
            from_file = engine.validate_template(self.IN_MEMORY_TEMPLATE)
            from_str = engine.validate_template(TemplateContent(self._template_text()))
            self.assertTrue(from_file.diagnostics, f"{engine.engine_name()}: fixture must produce diagnostics")
            self.assertEqual(from_file.diagnostics, from_str.diagnostics, engine.engine_name())
            self.assertEqual(from_file.status, from_str.status, engine.engine_name())

    def test_bytes_content_matches_file_on_every_engine(self):
        with open(self.IN_MEMORY_TEMPLATE, "rb") as f:
            template_bytes = f.read()
        for engine in (REGO, CEL, COMPOSITE):
            from_file = engine.validate_template(self.IN_MEMORY_TEMPLATE)
            from_bytes = engine.validate_template(TemplateContent(template_bytes))
            self.assertEqual(from_file.diagnostics, from_bytes.diagnostics, engine.engine_name())

    def test_default_name_labels_in_memory_reports(self):
        self.assertEqual("template", DEFAULT_TEMPLATE_NAME)
        self.assertEqual(DEFAULT_TEMPLATE_NAME, REGO.validate_template(TemplateContent("Resources: {}")).file_path)
        self.assertEqual(DEFAULT_TEMPLATE_NAME, REGO.validate_template(b"Resources: {}").file_path)

    def test_supplied_name_labels_the_report(self):
        template = TemplateContent("Resources: {}", name="inline/template.yaml")
        self.assertEqual("inline/template.yaml", template.name)
        self.assertEqual("inline/template.yaml", REGO.validate_template(template).file_path)

    def test_malformed_str_content_reports_error_status(self):
        report = CEL.validate_template(TemplateContent("not: a: valid: yaml: ["))
        self.assertEqual(ReportStatus.ERROR, report.status)
        self.assertEqual("F1101", report.diagnostics[0].rule_id)

    def test_rejects_content_that_is_neither_str_nor_bytes(self):
        with self.assertRaises(TypeError):
            TemplateContent(42)
        with self.assertRaises(TypeError):
            TemplateContent({"Resources": {}})

    def test_template_model_parses_str_content(self):
        from_file = TemplateModel(self.IN_MEMORY_TEMPLATE)
        from_str = TemplateModel(TemplateContent(self._template_text()))
        self.assertEqual(list(from_file.resources()), list(from_str.resources()))
        self.assertEqual(from_file.to_diagnostic_model(), from_str.to_diagnostic_model())

    def test_schema_validator_validates_str_content_like_file(self):
        validator = SchemaValidator()
        from_file = validator.validate(self.IN_MEMORY_TEMPLATE)
        self.assertEqual(from_file, validator.validate(TemplateContent(self._template_text())))


class DetailLevelTest(unittest.TestCase):
    """validate_template returns a detailed-shaped report whose enrichment is
    governed by config.detail_level, which defaults to DETAILED."""

    def _enrichment_shape(self, report):
        return [
            (d.rule_id, d.phase is not None, d.context is not None, d.rule_description is not None)
            for d in report.diagnostics
        ]

    def test_standard_detail_omits_enrichment(self):
        report = REGO.validate_template(UNENCRYPTED_BUCKET, ValidateConfig(detail_level=DetailLevel.STANDARD))
        self.assertTrue(report.diagnostics, "template must produce diagnostics")
        self.assertTrue(
            all(d.phase is None and d.context is None for d in report.diagnostics),
            "STANDARD must leave the phase tag and violation context unset",
        )

    def test_detailed_detail_populates_enrichment(self):
        report = REGO.validate_template(UNENCRYPTED_BUCKET, ValidateConfig(detail_level=DetailLevel.DETAILED))
        self.assertTrue(
            all(d.phase is not None for d in report.diagnostics),
            "DETAILED must tag every diagnostic with its evaluation phase",
        )

    def test_omitting_detail_level_defaults_to_detailed(self):
        default_shape = self._enrichment_shape(REGO.validate_template(UNENCRYPTED_BUCKET))
        detailed_shape = self._enrichment_shape(
            REGO.validate_template(UNENCRYPTED_BUCKET, ValidateConfig(detail_level=DetailLevel.DETAILED))
        )
        standard_shape = self._enrichment_shape(
            REGO.validate_template(UNENCRYPTED_BUCKET, ValidateConfig(detail_level=DetailLevel.STANDARD))
        )
        self.assertEqual(detailed_shape, default_shape, "omitting detail_level must behave as DETAILED")
        self.assertNotEqual(standard_shape, default_shape, "the default must not be STANDARD")


class AdditionalSchemasTest(unittest.TestCase):
    def test_additional_schemas_apply_through_the_public_config_on_all_engines(self):
        from cloudformation_validate import SchemaValidatorConfig

        schema_config = SchemaValidatorConfig(
            additional_schemas=[AdditionalSchemaSource(type_name=None, schema=LAMBDA_OVERLAY_SCHEMA)]
        )
        engine_config = EngineConfig(schema_validator_config=schema_config)
        composite_config = CompositeEngineConfig(schema_validator_config=schema_config)
        for name, baseline, configured in (
            ("rego", REGO, RegoEngine(engine_config)),
            ("cel", CEL, CelEngine(engine_config)),
            ("composite", COMPOSITE, CompositeEngine(composite_config)),
        ):
            baseline_report = baseline.validate_template(TEMPLATE_WITH_OVERLAY_PROPERTY)
            self.assertTrue(
                any(d.rule_id == "F3002" for d in baseline_report.diagnostics),
                f"{name} baseline must report the unpublished property",
            )
            report = configured.validate_template(TEMPLATE_WITH_OVERLAY_PROPERTY)
            self.assertFalse(
                any(d.rule_id == "F3002" for d in report.diagnostics),
                f"{name} public config must apply the overlay",
            )

    def test_file_helper_loads_the_schema_and_optional_type_name(self):
        with tempfile.TemporaryDirectory() as directory:
            schema_path = os.path.join(directory, "schema.json")
            with open(schema_path, "w", encoding="utf-8") as f:
                f.write(LAMBDA_OVERLAY_SCHEMA)

            source = file_to_additional_schema_source(schema_path, "AWS::Lambda::Function")

        self.assertEqual("AWS::Lambda::Function", source.type_name)
        self.assertEqual(LAMBDA_OVERLAY_SCHEMA, source.schema)


class CustomRulesTest(unittest.TestCase):
    def assert_custom_rule_fires(self, engine):
        report = engine.validate_template(UNENCRYPTED_BUCKET)
        custom = [d for d in report.diagnostics if d.rule_id == "CUSTOM001"]
        name = engine.engine_name()
        self.assertEqual(1, len(custom), f"custom rule must fire once via {name}")
        self.assertEqual(
            ["CUSTOM001"],
            [d.rule_id for d in report.diagnostics if d.source == RuleOrigin.CUSTOM],
            f"{name}: no other custom-origin diagnostic may appear",
        )
        finding = custom[0]
        self.assertEqual(Severity.ERROR, finding.severity, name)
        self.assertEqual(RuleOrigin.CUSTOM, finding.source, name)
        self.assertIsNotNone(finding.entity, name)
        self.assertEqual("MyBucket", finding.entity.logical_id, name)
        self.assertEqual("AWS::S3::Bucket", finding.entity.resource_type, name)
        self.assertEqual("S3 bucket must have encryption configured", finding.message, name)

    def test_cel_custom_rule_fires(self):
        config = EngineConfig(
            custom_rules=[ExternalRuleSource(name="cel_custom.json", content=load_rule("cel_custom.json"))]
        )
        self.assert_custom_rule_fires(CelEngine(config))

    def test_rego_custom_rule_fires(self):
        config = EngineConfig(
            custom_rules=[ExternalRuleSource(name="rego_custom.rego", content=load_rule("rego_custom.rego"))]
        )
        self.assert_custom_rule_fires(RegoEngine(config))

    def test_composite_cel_custom_rule_fires(self):
        config = CompositeEngineConfig(
            cel_rules=[ExternalRuleSource(name="cel_custom.json", content=load_rule("cel_custom.json"))]
        )
        self.assert_custom_rule_fires(CompositeEngine(config))

    def test_composite_rego_custom_rule_fires(self):
        config = CompositeEngineConfig(
            rego_rules=[ExternalRuleSource(name="rego_custom.rego", content=load_rule("rego_custom.rego"))]
        )
        self.assert_custom_rule_fires(CompositeEngine(config))

    def test_guard_rule_fires_on_all_engines(self):
        guard_rule = ExternalRuleSource(name="guard_encryption.guard", content=load_rule("guard_encryption.guard"))
        engine_config = EngineConfig(guard_rules=[guard_rule])
        engines = (
            RegoEngine(engine_config),
            CelEngine(engine_config),
            CompositeEngine(CompositeEngineConfig(guard_rules=[guard_rule])),
        )
        for engine in engines:
            report = engine.validate_template(UNENCRYPTED_BUCKET)
            guard_hits = [d for d in report.diagnostics if d.rule_id == "check_bucket_encryption"]
            self.assertEqual(1, len(guard_hits), f"guard rule must fire once via {engine.engine_name()}")
            finding = guard_hits[0]
            self.assertEqual(RuleOrigin.GUARD, finding.source, engine.engine_name())
            self.assertEqual(Severity.ERROR, finding.severity, engine.engine_name())
            self.assertIsNotNone(finding.entity, engine.engine_name())
            self.assertEqual("MyBucket", finding.entity.logical_id, engine.engine_name())
            self.assertEqual("S3 bucket must have encryption configured", finding.message, engine.engine_name())


class CompositeEngineTest(unittest.TestCase):
    def test_composite_engine_reports_name_composite(self):
        self.assertEqual("composite", COMPOSITE.engine_name())

    def test_default_composite_matches_builtin_engine_diagnostics(self):
        composite_diagnostics = COMPOSITE.validate_template(UNENCRYPTED_BUCKET).diagnostics
        self.assertEqual(
            CEL.validate_template(UNENCRYPTED_BUCKET).diagnostics,
            composite_diagnostics,
            "composite with no custom rules must produce exactly the built-in diagnostics",
        )
        self.assertEqual(
            REGO.validate_template(UNENCRYPTED_BUCKET).diagnostics,
            composite_diagnostics,
            "composite defaults must match the parity engines",
        )

    def test_cel_custom_rule_fires_alongside_builtins(self):
        config = CompositeEngineConfig(
            cel_rules=[ExternalRuleSource(name="cel_custom.json", content=load_rule("cel_custom.json"))]
        )
        report = CompositeEngine(config).validate_template(UNENCRYPTED_BUCKET)

        custom = [d for d in report.diagnostics if d.rule_id == "CUSTOM001"]
        self.assertEqual(1, len(custom), "custom cel rule must fire exactly once")
        self.assertEqual("S3 bucket must have encryption configured", custom[0].message)

        builtin_diagnostics = [d for d in report.diagnostics if d.source != RuleOrigin.CUSTOM]
        self.assertEqual(
            CEL.validate_template(UNENCRYPTED_BUCKET).diagnostics,
            builtin_diagnostics,
            "built-in diagnostics must appear exactly once alongside the custom cel finding",
        )

    def test_rego_custom_rule_fires_alongside_builtins(self):
        config = CompositeEngineConfig(
            rego_rules=[ExternalRuleSource(name="rego_custom.rego", content=load_rule("rego_custom.rego"))]
        )
        report = CompositeEngine(config).validate_template(UNENCRYPTED_BUCKET)

        custom = [d for d in report.diagnostics if d.rule_id == "CUSTOM001"]
        self.assertEqual(1, len(custom), "custom rego rule must fire exactly once")
        self.assertEqual("S3 bucket must have encryption configured", custom[0].message)

        builtin_diagnostics = [d for d in report.diagnostics if d.source != RuleOrigin.CUSTOM]
        self.assertEqual(
            CEL.validate_template(UNENCRYPTED_BUCKET).diagnostics,
            builtin_diagnostics,
            "built-in diagnostics must appear exactly once alongside the custom finding",
        )

    def test_disable_builtin_rules_leaves_only_the_external_guard_finding(self):
        guard_rule = ExternalRuleSource(name="guard_encryption.guard", content=load_rule("guard_encryption.guard"))
        composite = CompositeEngine(CompositeEngineConfig(guard_rules=[guard_rule]))

        report = composite.validate_template(
            os.path.join(TEMPLATES, "bad", "invalid_deletion_policy.yaml"),
            ValidateConfig(disable_builtin_rules=True),
        )

        rule_ids = [d.rule_id for d in report.diagnostics]
        self.assertEqual(["check_bucket_encryption"], rule_ids)


class TemplateModelTest(unittest.TestCase):
    def test_model_exposes_template_structure(self):
        model = TemplateModel(UNENCRYPTED_BUCKET)
        resources = model.resources()
        self.assertEqual(["MyBucket"], list(resources))
        self.assertEqual("AWS::S3::Bucket", resources["MyBucket"].resource_type)
        self.assertEqual({}, model.parameters())
        self.assertEqual({}, model.outputs())
        self.assertEqual([], model.conditions())
        self.assertEqual([], model.transforms())
        self.assertIsNone(model.format_version())

    def test_source_location_resolves_paths(self):
        model = TemplateModel(UNENCRYPTED_BUCKET)
        span = model.source_location("Resources/MyBucket/Properties/BucketName")
        self.assertIsNotNone(span)
        self.assertGreater(span.start_line, 0)
        self.assertIsNone(model.source_location("Resources/DoesNotExist"))

    def test_parameters_expose_declared_type_and_length_constraints(self):
        parameters = TemplateModel(OPEN_SSH_TEMPLATE).parameters()

        self.assertEqual(["BucketSuffix"], list(parameters))
        suffix = parameters["BucketSuffix"]
        self.assertEqual("String", suffix.param_type)
        self.assertEqual(3, suffix.min_length)
        self.assertEqual(10, suffix.max_length)

    def test_parameters_are_empty_when_the_template_declares_none(self):
        self.assertEqual({}, TemplateModel(UNENCRYPTED_BUCKET).parameters())

    def test_diagnostic_model_lists_resources(self):
        diagnostic = TemplateModel(UNENCRYPTED_BUCKET).to_diagnostic_model()
        self.assertEqual(1, len(diagnostic.resources))


class ErrorHandlingTest(unittest.TestCase):
    def test_parse_of_garbage_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            TemplateModel(b"\x00\x01garbage")

    def test_invalid_custom_rule_raises_validation_error(self):
        config = EngineConfig(custom_rules=[BROKEN_REGO_RULE])
        with self.assertRaises(ValidationError) as context:
            RegoEngine(config)
        self.assertIn(BROKEN_REGO_RULE.name, str(context.exception))

    def test_fresh_engine_validates_after_failed_construction(self):
        with self.assertRaises(ValidationError):
            RegoEngine(EngineConfig(custom_rules=[BROKEN_REGO_RULE]))

        report = RegoEngine().validate_template(GOOD_TEMPLATE)

        self.assertEqual(ReportStatus.OK, report.status)


class LogicalIdFilterTest(unittest.TestCase):
    def test_exclude_filter_scopes_diagnostics_to_matching_entity_type(self):
        unfiltered = REGO.validate_template(UNENCRYPTED_BUCKET)
        self.assertTrue(
            any(
                diagnostic.entity is not None and diagnostic.entity.logical_id == "MyBucket"
                for diagnostic in unfiltered.diagnostics
            ),
            "fixture must produce MyBucket diagnostics",
        )
        config = ValidateConfig(
            exclude=RuleFilterConfig(
                logical_ids=[
                    LogicalIdFilter(
                        rule_id=None,
                        logical_id="MyBucket",
                        entity_type=EntityType.RESOURCE,
                    )
                ]
            )
        )
        report = REGO.validate_template(UNENCRYPTED_BUCKET, config)
        matching = [
            diagnostic
            for diagnostic in report.diagnostics
            if diagnostic.entity is not None and diagnostic.entity.logical_id == "MyBucket"
        ]
        self.assertEqual([], matching)


class NativeLoaderTest(unittest.TestCase):
    def test_unsupported_operating_system_raises_clear_error(self):
        with mock.patch.object(native_loader.sys, "platform", "freebsd14"):
            with self.assertRaisesRegex(RuntimeError, "no native library for operating system 'freebsd14'"):
                native_loader.native_library_dir()


class InvalidInputTest(unittest.TestCase):
    def test_empty_template_reports_fatal_parse_rule(self):
        for engine in (REGO, CEL, COMPOSITE):
            report = engine.validate_template(os.path.join(TEMPLATES, "empty.yaml"))
            self.assertEqual(ReportStatus.ERROR, report.status)
            self.assertEqual("F1101", report.diagnostics[0].rule_id)
            self.assertEqual(Severity.FATAL, report.diagnostics[0].severity)


class TemplateModelFixtureTest(unittest.TestCase):
    def test_minimal_template_sections(self):
        model = TemplateModel(os.path.join(TEMPLATES, "good", "minimal.yaml"))
        self.assertEqual("2010-09-09", model.format_version())
        self.assertIn("IamPipeline", model.resources())
        self.assertEqual([], model.conditions())
        self.assertEqual([], model.transforms())

    def test_generic_template_sections(self):
        model = TemplateModel(os.path.join(TEMPLATES, "good", "generic.yaml"))
        self.assertEqual("A sample template", model.description())
        self.assertIn("ProdVolumeSize", model.conditions())
        self.assertIn("ElasticIP", model.outputs())
        diagnostic = model.to_diagnostic_model()
        self.assertIsNotNone(diagnostic.template)
        self.assertTrue(diagnostic.resources)

    def test_rejects_malformed_yaml(self):
        with self.assertRaises(ValidationError):
            TemplateModel(os.path.join(TEMPLATES, "malformed.yaml"))


class CombinedCustomGuardListingTest(unittest.TestCase):
    def assert_sorted_and_identical(self, cel, rego, composite):
        # Rego discovers custom rule metadata during evaluation.
        rego.validate_template(os.path.join(TEMPLATES, "bad", "invalid_deletion_policy.yaml"))
        listings = {}
        for name, engine in (("cel", cel), ("rego", rego), ("composite", composite)):
            rules = engine.list_rules()
            ids = [r.id for r in rules]
            self.assertEqual(ids, sorted(ids), f"{name}: rules must be sorted by id")
            listings[name] = rules
        self.assertEqual(listings["cel"], listings["rego"])
        self.assertEqual(listings["cel"], listings["composite"])
        return {rule.id: rule for rule in listings["rego"]}

    def test_single_combined_custom_and_guard(self):
        cel = CelEngine(
            EngineConfig(
                custom_rules=[ExternalRuleSource(name="cel_custom.json", content=load_rule("cel_custom.json"))],
                guard_rules=[
                    ExternalRuleSource(name="guard_encryption.guard", content=load_rule("guard_encryption.guard"))
                ],
            )
        )
        rego = RegoEngine(
            EngineConfig(
                custom_rules=[ExternalRuleSource(name="rego_custom.rego", content=load_rule("rego_custom.rego"))],
                guard_rules=[
                    ExternalRuleSource(name="guard_encryption.guard", content=load_rule("guard_encryption.guard"))
                ],
            )
        )
        composite = CompositeEngine(
            CompositeEngineConfig(
                cel_rules=[ExternalRuleSource(name="cel_custom.json", content=load_rule("cel_custom.json"))],
                guard_rules=[
                    ExternalRuleSource(name="guard_encryption.guard", content=load_rule("guard_encryption.guard"))
                ],
            )
        )
        rules = self.assert_sorted_and_identical(cel, rego, composite)
        self.assertEqual(RuleOrigin.CUSTOM, rules["CUSTOM001"].origin)
        self.assertEqual(RuleOrigin.GUARD, rules["check_bucket_encryption"].origin)

    def test_multi_combined_custom_and_guard(self):
        guard_rules = [
            ExternalRuleSource(name="guard_encryption.guard", content=load_rule("guard_encryption.guard")),
            ExternalRuleSource(name="guard_multi.guard", content=load_rule("guard_multi.guard")),
        ]
        cel = CelEngine(
            EngineConfig(
                custom_rules=[
                    ExternalRuleSource(name="cel_multi_custom.json", content=load_rule("cel_multi_custom.json"))
                ],
                guard_rules=guard_rules,
            )
        )
        rego = RegoEngine(
            EngineConfig(
                custom_rules=[
                    ExternalRuleSource(name="rego_multi_custom.rego", content=load_rule("rego_multi_custom.rego"))
                ],
                guard_rules=guard_rules,
            )
        )
        composite = CompositeEngine(
            CompositeEngineConfig(
                cel_rules=[
                    ExternalRuleSource(name="cel_multi_custom.json", content=load_rule("cel_multi_custom.json"))
                ],
                guard_rules=guard_rules,
            )
        )
        rules = self.assert_sorted_and_identical(cel, rego, composite)
        expected = {
            "CUSTOM010": (Severity.ERROR, RuleOrigin.CUSTOM, "S3 bucket must have versioning enabled"),
            "CUSTOM011": (Severity.WARN, RuleOrigin.CUSTOM, "S3 bucket should have lifecycle rules configured"),
            "check_bucket_encryption": (None, RuleOrigin.GUARD, "S3 bucket must have encryption configured"),
            "check_bucket_versioning": (None, RuleOrigin.GUARD, "S3 bucket must have versioning enabled"),
            "check_bucket_lifecycle": (None, RuleOrigin.GUARD, "S3 bucket should have lifecycle rules configured"),
        }
        for rule_id, (severity, origin, description) in expected.items():
            self.assertIn(rule_id, rules, f"{rule_id} must be listed")
            actual = rules[rule_id]
            if severity is not None:
                self.assertEqual(severity, actual.severity, rule_id)
            self.assertEqual(origin, actual.origin, rule_id)
            self.assertEqual(description, actual.description, rule_id)


class AwsCliCommandTest(unittest.TestCase):
    def test_s3_create_bucket_synthesizes_on_all_engines(self):
        request = AwsCliCommand("s3", "CreateBucket", {"Bucket": "synthetic-bucket"})
        results = {}
        for engine in (REGO, CEL, COMPOSITE):
            name = engine.engine_name()
            validation = engine.validate_aws_cli_command(request)
            self.assertEqual(AwsCliCommandValidationStatus.VALIDATED, validation.status, name)
            self.assertEqual(AwsCliOperationKind.CLOUD_FORMATION_CREATE, validation.operation_kind, name)
            self.assertEqual(["AWS::S3::Bucket"], validation.resource_types, name)
            self.assertEqual(AwsCliTemplateSource.SYNTHESIZED_CREATE, validation.template_source, name)
            self.assertIsNotNone(validation.report, name)
            self.assertIsNotNone(validation.template, f"{name}: a validated request must carry template bytes")
            document = json.loads(validation.template)
            self.assertEqual("AWS::S3::Bucket", document["Resources"]["Resource"]["Type"], name)
            self.assertEqual("synthetic-bucket", document["Resources"]["Resource"]["Properties"]["BucketName"], name)
            results[name] = validation
        # Every engine must agree with rego on the modeled template and diagnostics, not timings.
        for name, result in results.items():
            if name == "rego":
                continue
            self.assertEqual(results["rego"].template, result.template, name)
            self.assertEqual(diagnostic_keys(results["rego"].report), diagnostic_keys(result.report), name)

    def test_validate_template_preserves_exact_template_body_bytes(self):
        # Distinctive whitespace and key order a reserialization would not reproduce.
        template_body = b'{\n    "Resources": {\n        "Bucket": { "Type": "AWS::S3::Bucket" }\n    }\n}'
        request = AwsCliCommand("cloudformation", "ValidateTemplate", {"TemplateBody": template_body})
        for engine in (REGO, CEL, COMPOSITE):
            name = engine.engine_name()
            validation = engine.validate_aws_cli_command(request)
            self.assertEqual(AwsCliCommandValidationStatus.VALIDATED, validation.status, name)
            self.assertEqual(AwsCliTemplateSource.TEMPLATE_BODY, validation.template_source, name)
            self.assertEqual(template_body, validation.template, f"{name}: TemplateBody must be preserved byte-for-byte")

    def test_conservatively_skips_nested_dynamodb_fields(self):
        request = AwsCliCommand(
            "dynamodb",
            "CreateTable",
            {
                "TableName": "Synthetic",
                "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
                "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
                "BillingMode": "PAY_PER_REQUEST",
            },
        )
        for engine in (REGO, CEL, COMPOSITE):
            name = engine.engine_name()
            validation = engine.validate_aws_cli_command(request)
            self.assertEqual(AwsCliCommandValidationStatus.SKIPPED, validation.status, name)
            self.assertIsNone(validation.report, name)
            self.assertIsNone(validation.template, name)
            self.assertEqual(["AWS::DynamoDB::Table"], validation.resource_types, name)
            self.assertIn("has no mapping", validation.reason, name)

    def test_does_not_guess_noncanonical_service_alias(self):
        # CloudWatch's canonical botocore name is "cloudwatch"; "monitoring" is its
        # signing name. The core resolves the canonical name but never the alias.
        canonical = AwsCliCommand("cloudwatch", "PutMetricAlarm", {"AlarmName": "synthetic"})
        alias = AwsCliCommand("monitoring", "PutMetricAlarm", {"AlarmName": "synthetic"})
        for engine in (REGO, CEL, COMPOSITE):
            name = engine.engine_name()
            canonical_validation = engine.validate_aws_cli_command(canonical)
            self.assertIn("AWS::CloudWatch::Alarm", canonical_validation.resource_types, name)
            alias_validation = engine.validate_aws_cli_command(alias)
            self.assertEqual(AwsCliCommandValidationStatus.SKIPPED, alias_validation.status, name)
            self.assertNotIn("AWS::CloudWatch::Alarm", alias_validation.resource_types, name)
            self.assertIsNone(alias_validation.template, name)

    def test_marks_unsupported_request_values_conservatively_instead_of_coercing_them(self):
        supported_request = AwsCliCommand("s3", "CreateBucket", {"Bucket": "synthetic-bucket"})
        unsupported_request = AwsCliCommand("s3", "CreateBucket", {"Bucket": object()})

        for engine in (REGO, CEL, COMPOSITE):
            name = engine.engine_name()
            supported = engine.validate_aws_cli_command(supported_request)
            self.assertEqual(
                AwsCliCommandValidationStatus.VALIDATED,
                supported.status,
                f"{name}: supported control status",
            )

            validation = engine.validate_aws_cli_command(unsupported_request)
            self.assertEqual(AwsCliCommandValidationStatus.SKIPPED, validation.status, name)
            self.assertIsNone(validation.report, name)
            self.assertIsNone(validation.template, name)

    def test_preserves_signed_and_unsigned_64_bit_extremes(self):
        request = AwsCliCommand(
            "lambda",
            "CreateFunction",
            {"MemorySize": 2**64 - 1, "Timeout": -(2**63)},
        )

        for engine in (REGO, CEL, COMPOSITE):
            name = engine.engine_name()
            validation = engine.validate_aws_cli_command(request)
            self.assertEqual(AwsCliCommandValidationStatus.VALIDATED, validation.status, name)
            self.assertIsNotNone(validation.template, f"{name}: validated request must carry template bytes")
            template = validation.template.decode("utf-8")
            self.assertIn('"MemorySize":18446744073709551615', template, name)
            self.assertIn('"Timeout":-9223372036854775808', template, name)

    def test_encodes_python_datetime_values_as_iso_8601_strings(self):
        timestamp = datetime.datetime(2024, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc)
        request = AwsCliCommand("lambda", "CreateFunction", {"Description": timestamp})

        for engine in (REGO, CEL, COMPOSITE):
            name = engine.engine_name()
            validation = engine.validate_aws_cli_command(request)
            self.assertEqual(AwsCliCommandValidationStatus.VALIDATED, validation.status, name)
            self.assertIsNotNone(validation.template, f"{name}: validated request must carry template bytes")
            template = validation.template.decode("utf-8")
            self.assertIn('"Description":"2024-01-02T03:04:05+00:00"', template, name)


if __name__ == "__main__":
    unittest.main(verbosity=2)

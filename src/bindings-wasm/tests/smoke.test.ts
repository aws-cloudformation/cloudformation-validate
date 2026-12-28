import { describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import type { ValidateConfig } from '@aws/cloudformation-validate';

const {
    RegoEngine,
    CelEngine,
    CompositeEngine,
    AwsCliCommand,
    SchemaValidator,
    SchemaFile,
    TemplateModel,
    TemplateFile,
    TemplateContent,
    DEFAULT_TEMPLATE_NAME,
    version,
} = require('@aws/cloudformation-validate');

const TEMPLATES_ROOT = path.resolve(__dirname, '../../resources/templates');
const RULES_DIR = path.resolve(__dirname, '../../resources/rules');
const EXPECTED_DIR = path.resolve(__dirname, '../../resources/expected');

function loadTemplate(rel: string): InstanceType<typeof TemplateFile> {
    return new TemplateFile(path.join(TEMPLATES_ROOT, rel));
}

function loadRule(filename: string): string {
    return fs.readFileSync(path.join(RULES_DIR, filename), 'utf-8');
}

const CHUNK_PREFIX = 'validation_reports';
const CHUNK_EXTENSION = '.json';
const SNAPSHOT_EXCLUDED_RULE_IDS_PATH = path.join(EXPECTED_DIR, 'snapshot_excluded_rule_ids.txt');
const SNAPSHOT_EXCLUDED_RULE_IDS = new Set(
    fs
        .readFileSync(SNAPSHOT_EXCLUDED_RULE_IDS_PATH, 'utf-8')
        .split(/\r?\n/)
        .map((ruleId) => ruleId.trim())
        .filter((ruleId) => ruleId.length > 0),
);
if (SNAPSHOT_EXCLUDED_RULE_IDS.size === 0) {
    throw new Error(`snapshot exclusion manifest is empty: ${SNAPSHOT_EXCLUDED_RULE_IDS_PATH}`);
}
const SEVERITY_COUNT_FIELDS: Record<string, string> = {
    FATAL: 'fatal',
    ERROR: 'errors',
    WARN: 'warnings',
    INFO: 'informational',
    DEBUG: 'debug',
};

/**
 * Discover all numbered snapshot chunk files (validation_reportsN.json) in numeric
 * order and strictly merge them into a single map. Fails on no chunks, non-object
 * JSON, or duplicate template keys.
 */
function loadCombinedSnapshots(): Record<string, unknown> {
    const entries = fs.readdirSync(EXPECTED_DIR);
    const chunks: { index: number; path: string }[] = [];
    const pattern = new RegExp(`^${CHUNK_PREFIX}([1-9][0-9]*)${CHUNK_EXTENSION.replace('.', '\\.')}$`);
    for (const entry of entries) {
        const match = pattern.exec(entry);
        if (match) {
            const index = parseInt(match[1], 10);
            chunks.push({ index, path: path.join(EXPECTED_DIR, entry) });
        }
    }
    if (chunks.length === 0) {
        throw new Error(`no snapshot chunk files (${CHUNK_PREFIX}N${CHUNK_EXTENSION}) found in ${EXPECTED_DIR}`);
    }
    chunks.sort((a, b) => a.index - b.index);

    for (let i = 0; i < chunks.length; i++) {
        if (chunks[i].index !== i + 1) {
            throw new Error(
                `non-contiguous snapshot chunk sequence: expected index ${i + 1} but found ${chunks[i].index}`,
            );
        }
    }

    const merged: Record<string, unknown> = {};
    for (const chunk of chunks) {
        const data = JSON.parse(fs.readFileSync(chunk.path, 'utf-8'));
        if (typeof data !== 'object' || data === null || Array.isArray(data)) {
            throw new Error(`snapshot chunk ${path.basename(chunk.path)} is not a JSON object`);
        }
        for (const [key, value] of Object.entries(data)) {
            if (key in merged) {
                throw new Error(`duplicate template key "${key}" in chunk ${path.basename(chunk.path)}`);
            }
            merged[key] = value;
        }
    }
    return merged;
}

const COMBINED_SNAPSHOTS: Record<string, unknown> = loadCombinedSnapshots();

/**
 * Recursively discover all template files (.yaml/.yml/.json) under the templates
 * root, excluding security fixtures. Returns sorted forward-slash relative paths.
 */
function discoverAllTemplates(): string[] {
    if (!fs.existsSync(TEMPLATES_ROOT)) {
        throw new Error(`templates directory does not exist: ${TEMPLATES_ROOT}`);
    }
    const templates: string[] = [];
    function walk(dir: string) {
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
            const full = path.join(dir, entry.name);
            if (entry.isDirectory()) walk(full);
            else if (/\.(yaml|yml|json)$/.test(entry.name)) {
                templates.push(path.relative(TEMPLATES_ROOT, full).replace(/\\/g, '/'));
            }
        }
    }
    walk(TEMPLATES_ROOT);
    if (templates.length === 0) {
        throw new Error(`no templates discovered in ${TEMPLATES_ROOT}`);
    }
    return templates.sort();
}

const EXPECTED_TEMPLATES = discoverAllTemplates();

const ENRICHMENT_DIAGNOSTIC_FIELDS = ['documentationUrl', 'context', 'ruleDescription', 'phase', 'section'];

const CEL = new CelEngine();
const REGO = new RegoEngine();
const COMPOSITE = new CompositeEngine();

const TEMPLATE_WITH_OVERLAY_PROPERTY = `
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
`;

const LAMBDA_OVERLAY_SCHEMA = `{
  "typeName": "AWS::Lambda::Function",
  "properties": {"TestForOverride": {"type": "string"}}
}`;

const UNENCRYPTED_BUCKET = `
Resources:
  MyBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: my-test-bucket
`;

const OPEN_SSH_TEMPLATE = `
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
      BucketName: !Sub "example-bucket-\${BucketSuffix}"
  WebSecurityGroup:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: Allow inbound web traffic
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: 0.0.0.0/0
`;
const OPEN_SSH_RULE_ID = 'W2508';

const BROKEN_REGO_RULE = { name: 'broken.rego', content: 'not valid rego {{{' };

const ALL_ENGINES = [
    ['rego', REGO],
    ['cel', CEL],
    ['composite', COMPOSITE],
] as const;

function loadSnapshot(rel: string): unknown {
    return COMBINED_SNAPSHOTS[rel];
}

function stripSnapshotExcludedFields(report: any, filePath?: string): unknown {
    const clone = JSON.parse(JSON.stringify(report));
    if (!Array.isArray(clone.diagnostics)) {
        throw new Error('report has no diagnostics array');
    }
    const removed = clone.diagnostics.filter(
        (diagnostic: any) =>
            typeof diagnostic?.ruleId === 'string' && SNAPSHOT_EXCLUDED_RULE_IDS.has(diagnostic.ruleId),
    );
    clone.diagnostics = clone.diagnostics.filter(
        (diagnostic: any) =>
            typeof diagnostic?.ruleId !== 'string' || !SNAPSHOT_EXCLUDED_RULE_IDS.has(diagnostic.ruleId),
    );
    if (removed.length > 0) {
        const counts = clone.metadata?.counts;
        if (typeof counts !== 'object' || counts === null || Array.isArray(counts)) {
            throw new Error('report has no metadata.counts object');
        }
        for (const diagnostic of removed) {
            const countField = SEVERITY_COUNT_FIELDS[diagnostic.severity];
            if (countField === undefined) {
                throw new Error(`excluded diagnostic has unsupported severity: ${String(diagnostic.severity)}`);
            }
            const currentCount = counts[countField];
            if (!Number.isInteger(currentCount) || currentCount < 1) {
                throw new Error(`metadata.counts does not account for excluded ${diagnostic.severity} diagnostic`);
            }
            counts[countField] = currentCount - 1;
        }
    }
    if (filePath !== undefined) {
        clone.filePath = filePath;
    }
    delete clone.version;
    delete clone.performance;
    if (clone.metadata && typeof clone.metadata === 'object') {
        delete clone.metadata.rulesEvaluated;
        delete clone.metadata.cfnLintVersion;
        delete clone.metadata.resourceSchemaVersion;
        delete clone.metadata.suppressed;
    }
    return clone;
}

// ── version ──────────────────────────────────────────────────────────────────

function readExpectedVersion(): string {
    const expectedVersionPath = path.join(EXPECTED_DIR, 'version.txt');
    const expectedVersion = fs.readFileSync(expectedVersionPath, 'utf-8').trim();
    if (expectedVersion.length === 0) {
        throw new Error(`${expectedVersionPath} must not be empty`);
    }
    return expectedVersion;
}

describe('version', () => {
    it('returns the expected version fixture', () => {
        expect(version()).toBe(readExpectedVersion());
    });
});

// ── Engine construction ──────────────────────────────────────────────────────

describe('engine construction', () => {
    it("CelEngine reports name 'cel'", () => {
        const engine = new CelEngine();
        expect(engine.engineName()).toBe('cel');
        engine.free();
    });

    it("RegoEngine reports name 'rego'", () => {
        const engine = new RegoEngine();
        expect(engine.engineName()).toBe('rego');
        engine.free();
    });

    it("CompositeEngine reports name 'composite'", () => {
        const engine = new CompositeEngine();
        expect(engine.engineName()).toBe('composite');
        engine.free();
    });
});

// ── CompositeEngine ──────────────────────────────────────────────────────────

describe('CompositeEngine', () => {
    const BUCKET_TEMPLATE = 'bad/invalid_deletion_policy.yaml';

    it('with no external rules matches the built-in engine diagnostics and rules', () => {
        const engine = new CompositeEngine();
        const template = loadTemplate(BUCKET_TEMPLATE);
        const baseline = REGO.validateTemplate(template).diagnostics;
        expect(baseline.length, 'the parity template must produce built-in diagnostics').toBeGreaterThan(0);
        expect(engine.validateTemplate(template).diagnostics).toEqual(baseline);
        expect(engine.listRules()).toEqual(REGO.listRules());
        engine.free();
    });

    it('evaluates a custom CEL rule layered on top of the built-ins', () => {
        const builtinRuleCount = CEL.listRules().length;
        const engine = new CompositeEngine({
            celRules: [{ name: 'cel_custom.json', content: loadRule('cel_custom.json') }],
        });

        const report = engine.validateTemplate(loadTemplate(BUCKET_TEMPLATE));
        const customFindings = report.diagnostics.filter((d: any) => d.ruleId === 'CUSTOM001');
        expect(customFindings, 'CUSTOM001 must fire exactly once').toHaveLength(1);
        const [custom] = customFindings;
        expect(custom.severity).toBe('ERROR');
        expect(custom.source).toBe('CUSTOM');
        expect(custom.entity?.logicalId).toBe('Bucket');
        expect(custom.entity?.resourceType).toBe('AWS::S3::Bucket');
        expect(custom.message).toBe('S3 bucket must have encryption configured');
        expect(report.diagnostics.filter((d: any) => d.source === 'CUSTOM').map((d: any) => d.ruleId)).toEqual([
            'CUSTOM001',
        ]);
        expect(
            report.diagnostics.filter((d: any) => d.source !== 'CUSTOM'),
            'built-in diagnostics must match a standalone built-in run exactly',
        ).toEqual(CEL.validateTemplate(loadTemplate(BUCKET_TEMPLATE)).diagnostics);

        const rules = engine.listRules();
        const registered = rules.find((r: any) => r.id === 'CUSTOM001');
        expect(registered, 'CUSTOM001 must be listed').toBeDefined();
        expect(registered.origin).toBe('CUSTOM');
        expect(rules.filter((r: any) => r.origin !== 'CUSTOM').length).toBe(builtinRuleCount);
        engine.free();
    });

    it('evaluates a custom Rego rule layered on top of the built-ins', () => {
        const builtinRuleCount = CEL.listRules().length;
        const engine = new CompositeEngine({
            regoRules: [{ name: 'rego_custom.rego', content: loadRule('rego_custom.rego') }],
        });

        const report = engine.validateTemplate(loadTemplate(BUCKET_TEMPLATE));
        const customFindings = report.diagnostics.filter((d: any) => d.ruleId === 'CUSTOM001');
        expect(customFindings, 'CUSTOM001 must fire exactly once').toHaveLength(1);
        const [custom] = customFindings;
        expect(custom.severity).toBe('ERROR');
        expect(custom.source).toBe('CUSTOM');
        expect(custom.entity?.logicalId).toBe('Bucket');
        expect(custom.entity?.resourceType).toBe('AWS::S3::Bucket');
        expect(custom.message).toBe('S3 bucket must have encryption configured');
        expect(report.diagnostics.filter((d: any) => d.source === 'CUSTOM').map((d: any) => d.ruleId)).toEqual([
            'CUSTOM001',
        ]);
        expect(
            report.diagnostics.filter((d: any) => d.source !== 'CUSTOM'),
            'built-in diagnostics must match a standalone built-in run exactly',
        ).toEqual(CEL.validateTemplate(loadTemplate(BUCKET_TEMPLATE)).diagnostics);

        const rules = engine.listRules();
        const registered = rules.find((r: any) => r.id === 'CUSTOM001');
        expect(registered, 'CUSTOM001 must be listed').toBeDefined();
        expect(registered.origin).toBe('CUSTOM');
        expect(rules.filter((r: any) => r.origin !== 'CUSTOM').length).toBe(builtinRuleCount);
        engine.free();
    });

    it('evaluates a Guard rule layered on top of the built-ins', () => {
        const engine = new CompositeEngine({
            guardRules: [{ name: 'guard_encryption.guard', content: loadRule('guard_encryption.guard') }],
        });

        const report = engine.validateTemplate(loadTemplate(BUCKET_TEMPLATE));
        const guardFindings = report.diagnostics.filter((d: any) => d.ruleId === 'check_bucket_encryption');
        expect(guardFindings, 'check_bucket_encryption must fire exactly once').toHaveLength(1);
        const [guard] = guardFindings;
        expect(guard.severity).toBe('ERROR');
        expect(guard.source).toBe('GUARD');
        expect(guard.entity?.logicalId).toBe('Bucket');
        expect(guard.message).toBe('S3 bucket must have encryption configured');

        const listed = engine.listRules().find((r: any) => r.id === 'check_bucket_encryption');
        expect(listed, 'check_bucket_encryption must be listed').toBeDefined();
        expect(listed.origin).toBe('GUARD');
        engine.free();
    });

    it('disableBuiltinRules leaves only the external Guard finding', () => {
        const engine = new CompositeEngine({
            guardRules: [{ name: 'guard_encryption.guard', content: loadRule('guard_encryption.guard') }],
        });

        const report = engine.validateTemplate(loadTemplate(BUCKET_TEMPLATE), { disableBuiltinRules: true });
        const ruleIds = report.diagnostics.map((d: any) => d.ruleId);
        expect(ruleIds).toEqual(['check_bucket_encryption']);
        engine.free();
    });
});

// ── SchemaValidator ──────────────────────────────────────────────────────────

describe('SchemaValidator', () => {
    it('exposes schemas and rules', () => {
        const sv = new SchemaValidator();
        expect(sv.schemaCount()).toBeGreaterThan(0);
        const rules = sv.listRules();
        expect(rules.length).toBeGreaterThan(0);
        expect(rules[0].id).toBeDefined();
        sv.free();
    });
});

// ── listRules ────────────────────────────────────────────────────────────────

describe('listRules', () => {
    it('CelEngine rules are sorted by id', () => {
        const ids = CEL.listRules().map((r: any) => r.id);
        expect(ids.length).toBeGreaterThan(0);
        expect(ids).toEqual([...ids].sort());
    });

    it('RegoEngine rules are sorted by id', () => {
        const ids = REGO.listRules().map((r: any) => r.id);
        expect(ids.length).toBeGreaterThan(0);
        expect(ids).toEqual([...ids].sort());
    });

    it('CompositeEngine rules are sorted by id', () => {
        const ids = COMPOSITE.listRules().map((r: any) => r.id);
        expect(ids.length).toBeGreaterThan(0);
        expect(ids).toEqual([...ids].sort());
    });

    it('CelEngine, RegoEngine, and CompositeEngine list identical rules', () => {
        const celRules = CEL.listRules();
        const regoRules = REGO.listRules();
        expect(celRules).toEqual(regoRules);
        expect(COMPOSITE.listRules()).toEqual(regoRules);
    });
});

// ── TemplateModel (SemanticModel) ────────────────────────────────────────────

describe('TemplateModel', () => {
    it('parses format version and resources from minimal template', () => {
        const model = new TemplateModel(loadTemplate('good/minimal.yaml'));
        expect(model.formatVersion()).toBe('2010-09-09');
        const resources = model.resources();
        expect(Object.keys(resources)).toContain('IamPipeline');
        model.free();
    });

    it('parses description, conditions, and outputs from generic template', () => {
        const model = new TemplateModel(loadTemplate('good/generic.yaml'));
        expect(model.description()).toBe('A sample template');
        expect(model.conditions()).toContain('ProdVolumeSize');
        expect(model.outputs()).toHaveProperty('ElasticIP');
        model.free();
    });

    it('toDiagnosticModel returns template and resources sections', () => {
        const model = new TemplateModel(loadTemplate('good/generic.yaml'));
        const json = model.toDiagnosticModel();
        expect(json).toHaveProperty('template');
        expect(json).toHaveProperty('resources');
        model.free();
    });

    it('rejects malformed YAML', () => {
        expect(() => new TemplateModel(loadTemplate('malformed.yaml'))).toThrow();
    });

    it('minimal template has no conditions or transforms', () => {
        const model = new TemplateModel(loadTemplate('good/minimal.yaml'));
        expect(model.transforms()).toHaveLength(0);
        expect(model.conditions()).toHaveLength(0);
        model.free();
    });

    it('sourceLocation returns the span of a recorded path and null for a missing one', () => {
        const model = new TemplateModel(new TemplateContent(UNENCRYPTED_BUCKET));
        try {
            const span = model.sourceLocation('Resources/MyBucket/Properties/BucketName');
            expect(span, 'a recorded path must have a span').not.toBeNull();
            expect(span.startLine).toBeGreaterThan(0);
            expect(model.sourceLocation('Resources/DoesNotExist')).toBeNull();
        } finally {
            model.free();
        }
    });

    it('parameters exposes each declared parameter with its type and length constraints', () => {
        const model = new TemplateModel(new TemplateContent(OPEN_SSH_TEMPLATE));
        try {
            const parameters = model.parameters();
            expect(Object.keys(parameters)).toEqual(['BucketSuffix']);
            expect(parameters.BucketSuffix.paramType).toBe('String');
            expect(parameters.BucketSuffix.minLength).toBe(3);
            expect(parameters.BucketSuffix.maxLength).toBe(10);
        } finally {
            model.free();
        }
    });

    it('parameters is empty for a template that declares none', () => {
        const model = new TemplateModel(new TemplateContent(UNENCRYPTED_BUCKET));
        try {
            expect(model.parameters()).toEqual({});
        } finally {
            model.free();
        }
    });
});

// ── Invalid input ────────────────────────────────────────────────────────────

describe('invalid input', () => {
    it('CelEngine returns F1101 for empty template', () => {
        const report = CEL.validateTemplate(loadTemplate('empty.yaml'));
        expect(report.status).toBe('ERROR');
        expect(report.diagnostics[0].ruleId).toBe('F1101');
        expect(report.diagnostics[0].severity).toBe('FATAL');
    });

    it('RegoEngine returns F1101 for empty template', () => {
        const report = REGO.validateTemplate(loadTemplate('empty.yaml'));
        expect(report.status).toBe('ERROR');
        expect(report.diagnostics[0].ruleId).toBe('F1101');
        expect(report.diagnostics[0].severity).toBe('FATAL');
    });

    it('CompositeEngine returns F1101 for empty template', () => {
        const report = COMPOSITE.validateTemplate(loadTemplate('empty.yaml'));
        expect(report.status).toBe('ERROR');
        expect(report.diagnostics[0].ruleId).toBe('F1101');
        expect(report.diagnostics[0].severity).toBe('FATAL');
    });
});

// ── Valid input ──────────────────────────────────────────────────────────────

describe('valid template', () => {
    const PARITY_TEMPLATE = 'good/generic.yaml';
    const GOOD_TEMPLATE = 'good/minimal.yaml';

    it('all engines agree on an OK report for a good template', () => {
        const rego = REGO.validateTemplate(loadTemplate(PARITY_TEMPLATE));
        expect(rego.status).toBe('OK');
        expect(CEL.validateTemplate(loadTemplate(PARITY_TEMPLATE)).diagnostics).toEqual(rego.diagnostics);
        expect(COMPOSITE.validateTemplate(loadTemplate(PARITY_TEMPLATE)).diagnostics).toEqual(rego.diagnostics);
    });

    it('every engine reports OK with no error or fatal diagnostics, labeled with the template path', () => {
        const template = loadTemplate(GOOD_TEMPLATE);
        for (const [engineName, engine] of ALL_ENGINES) {
            const report = engine.validateTemplate(template);
            expect(report.status, `${engineName}: good template status`).toBe('OK');
            expect(report.filePath, `${engineName}: report filePath`).toBe(template.path);
            const errors = report.diagnostics.filter((d: any) => d.severity === 'ERROR' || d.severity === 'FATAL');
            expect(errors, `${engineName}: good template must have no errors`).toEqual([]);
        }
    });
});

// ── Validation config ────────────────────────────────────────────────────────

describe('validateTemplate config', () => {
    it('severityLevel ERROR excludes WARN, INFO, and DEBUG diagnostics', () => {
        const isBelowError = (d: any) => d.severity === 'WARN' || d.severity === 'INFO' || d.severity === 'DEBUG';
        const unfiltered = REGO.validateTemplate(new TemplateContent(UNENCRYPTED_BUCKET));
        expect(unfiltered.diagnostics.some(isBelowError), 'fixture must produce below-ERROR diagnostics').toBe(true);

        const report = REGO.validateTemplate(new TemplateContent(UNENCRYPTED_BUCKET), { severityLevel: 'ERROR' });

        expect(report.diagnostics.filter(isBelowError)).toEqual([]);
    });

    it('a typed logicalIds exclude filter scoped by entityType removes the matching entity diagnostics', () => {
        const targetsBucket = (d: any) => d.entity?.logicalId === 'MyBucket';
        const unfiltered = REGO.validateTemplate(new TemplateContent(UNENCRYPTED_BUCKET));
        expect(unfiltered.diagnostics.some(targetsBucket), 'fixture must produce MyBucket diagnostics').toBe(true);
        const config: ValidateConfig = {
            exclude: { logicalIds: [{ logicalId: 'MyBucket', entityType: 'Resource' }] },
        };

        const report = REGO.validateTemplate(new TemplateContent(UNENCRYPTED_BUCKET), config);

        expect(report.diagnostics.filter(targetsBucket)).toEqual([]);
    });

    for (const [engineName, engine] of ALL_ENGINES) {
        it(`${engineName} strict promotes warnings to errors and records strict in the metadata`, () => {
            const template = new TemplateContent(OPEN_SSH_TEMPLATE);

            const lenient = engine.validateTemplate(template, { severityLevel: 'WARN' });
            const strict = engine.validateTemplate(template, { severityLevel: 'WARN', strict: true });

            expect(lenient.diagnostics.map((d: any) => [d.ruleId, d.severity])).toEqual([[OPEN_SSH_RULE_ID, 'WARN']]);
            expect(lenient.metadata.strict).toBe(false);
            expect(strict.diagnostics.map((d: any) => [d.ruleId, d.severity])).toEqual([[OPEN_SSH_RULE_ID, 'ERROR']]);
            expect(strict.metadata.strict).toBe(true);
            expect(strict.metadata.counts.warnings).toBe(0);
            expect(strict.metadata.counts.errors).toBe(1);
        });
    }
});

// ── In-memory templates ──────────────────────────────────────────────────────

describe('TemplateContent', () => {
    const IN_MEMORY_TEMPLATE = 'bad/invalid_deletion_policy.yaml';
    const INLINE_NAME = 'inline/template.yaml';

    function templateText(rel: string): string {
        return fs.readFileSync(path.join(TEMPLATES_ROOT, rel), 'utf-8');
    }

    for (const [engineName, engine] of [
        ['RegoEngine', REGO],
        ['CelEngine', CEL],
        ['CompositeEngine', COMPOSITE],
    ] as const) {
        it(`${engineName} validates a string template identically to the same template on disk`, () => {
            const fromDisk = engine.validateTemplate(loadTemplate(IN_MEMORY_TEMPLATE));
            const fromString = engine.validateTemplate(new TemplateContent(templateText(IN_MEMORY_TEMPLATE)));
            expect(fromString.diagnostics).toEqual(fromDisk.diagnostics);
            expect(fromString.status).toBe(fromDisk.status);
            expect(fromDisk.diagnostics.length).toBeGreaterThan(0);
        });

        it(`${engineName} validates a Uint8Array template identically to the same template on disk`, () => {
            const bytes = fs.readFileSync(path.join(TEMPLATES_ROOT, IN_MEMORY_TEMPLATE));
            const fromDisk = engine.validateTemplate(loadTemplate(IN_MEMORY_TEMPLATE));
            const fromBytes = engine.validateTemplate(new TemplateContent(new Uint8Array(bytes)));
            expect(fromBytes.diagnostics).toEqual(fromDisk.diagnostics);
        });
    }

    it('labels the report with the default name when none is supplied', () => {
        const report = REGO.validateTemplate(new TemplateContent('Resources: {}'));
        expect(report.filePath).toBe(DEFAULT_TEMPLATE_NAME);
        expect(DEFAULT_TEMPLATE_NAME).toBe('template');
    });

    it('labels the report with the supplied name', () => {
        const template = new TemplateContent('Resources: {}', INLINE_NAME);
        expect(template.name).toBe(INLINE_NAME);
        expect(REGO.validateTemplate(template).filePath).toBe(INLINE_NAME);
    });

    it('returns F1101 for malformed in-memory YAML instead of throwing', () => {
        const report = REGO.validateTemplate(new TemplateContent('not: a: valid: yaml: ['));
        expect(report.status).toBe('ERROR');
        expect(report.diagnostics[0].ruleId).toBe('F1101');
    });

    it('rejects content that is neither a string nor a Uint8Array', () => {
        expect(() => new TemplateContent(42 as any)).toThrow(TypeError);
        expect(() => new TemplateContent({ Resources: {} } as any)).toThrow(TypeError);
    });

    it('TemplateModel parses an in-memory template', () => {
        const model = new TemplateModel(new TemplateContent(templateText('good/generic.yaml')));
        try {
            expect(model.description()).toBe('A sample template');
            expect(model.conditions()).toContain('ProdVolumeSize');
        } finally {
            model.free();
        }
    });

    it('SchemaValidator validates an in-memory template identically to the same template on disk', () => {
        const validator = new SchemaValidator();
        try {
            const fromDisk = validator.validate(loadTemplate(IN_MEMORY_TEMPLATE));
            const fromMemory = validator.validate(new TemplateContent(templateText(IN_MEMORY_TEMPLATE)));
            expect(fromMemory).toEqual(fromDisk);
        } finally {
            validator.free();
        }
    });
});

// ── AWS CLI command validation ──────────────────────────────────────────────

describe('AWS CLI command validation', () => {
    const engines = [
        ['rego', REGO],
        ['cel', CEL],
        ['composite', COMPOSITE],
    ] as const;

    function diagnosticKeys(report: any): string[] {
        return (report?.diagnostics ?? []).map(
            (diagnostic: any) =>
                `${diagnostic.ruleId}|${diagnostic.entity?.logicalId ?? ''}|${diagnostic.propertyPath ?? ''}`,
        );
    }

    it('synthesizes canonical S3 CreateBucket state on all engines', () => {
        const request = new AwsCliCommand('s3', 'CreateBucket', { Bucket: 'synthetic-bucket' });
        const validations: Record<string, any> = {};

        for (const [name, engine] of engines) {
            const validation = engine.validateAwsCliCommand(request);
            expect(validation.status, name).toBe('VALIDATED');
            expect(validation.operationKind, name).toBe('CLOUD_FORMATION_CREATE');
            expect(validation.resourceTypes, name).toEqual(['AWS::S3::Bucket']);
            expect(validation.templateSource, name).toBe('SYNTHESIZED_CREATE');
            expect(validation.report, name).not.toBeNull();
            expect(validation.template, name).toBeInstanceOf(Uint8Array);
            const document = JSON.parse(Buffer.from(validation.template).toString('utf8'));
            expect(document.Resources.Resource.Type, name).toBe('AWS::S3::Bucket');
            expect(document.Resources.Resource.Properties.BucketName, name).toBe('synthetic-bucket');
            validations[name] = validation;
        }

        for (const [name, validation] of Object.entries(validations)) {
            if (name === 'rego') continue;
            expect(Array.from(validation.template), name).toEqual(Array.from(validations.rego.template));
            expect(diagnosticKeys(validation.report), name).toEqual(diagnosticKeys(validations.rego.report));
        }
    });

    it('preserves CloudFormation TemplateBody bytes exactly on both engines', () => {
        const templateBody = Buffer.from(
            '{\n    "Resources": {\n        "Bucket": { "Type": "AWS::S3::Bucket" }\n    }\n}',
        );
        const request = new AwsCliCommand('cloudformation', 'ValidateTemplate', {
            TemplateBody: templateBody,
        });

        for (const [name, engine] of engines) {
            const validation = engine.validateAwsCliCommand(request);
            expect(validation.status, name).toBe('VALIDATED');
            expect(validation.templateSource, name).toBe('TEMPLATE_BODY');
            expect(validation.template, name).toBeInstanceOf(Uint8Array);
            expect(Buffer.from(validation.template), name).toEqual(templateBody);
        }
    });

    it('conservatively skips unmapped nested DynamoDB state on both engines', () => {
        const request = new AwsCliCommand('dynamodb', 'CreateTable', {
            TableName: 'Synthetic',
            KeySchema: [{ AttributeName: 'id', KeyType: 'HASH' }],
            AttributeDefinitions: [{ AttributeName: 'id', AttributeType: 'S' }],
            BillingMode: 'PAY_PER_REQUEST',
        });

        for (const [name, engine] of engines) {
            const validation = engine.validateAwsCliCommand(request);
            expect(validation.status, name).toBe('SKIPPED');
            expect(validation.report, name).toBeNull();
            expect(validation.template, name).toBeNull();
            expect(validation.resourceTypes, name).toEqual(['AWS::DynamoDB::Table']);
            expect(validation.reason, name).toContain('has no mapping');
        }
    });

    it('never guesses the noncanonical CloudWatch signing alias', () => {
        const canonical = new AwsCliCommand('cloudwatch', 'PutMetricAlarm', {
            AlarmName: 'synthetic',
        });
        const alias = new AwsCliCommand('monitoring', 'PutMetricAlarm', {
            AlarmName: 'synthetic',
        });

        for (const [name, engine] of engines) {
            const canonicalValidation = engine.validateAwsCliCommand(canonical);
            expect(canonicalValidation.resourceTypes, name).toContain('AWS::CloudWatch::Alarm');
            const aliasValidation = engine.validateAwsCliCommand(alias);
            expect(aliasValidation.status, name).toBe('SKIPPED');
            expect(aliasValidation.resourceTypes, name).not.toContain('AWS::CloudWatch::Alarm');
            expect(aliasValidation.template, name).toBeNull();
        }
    });

    it('preserves signed and unsigned 64-bit bigint values across the WASM boundary', () => {
        const request = new AwsCliCommand('lambda', 'CreateFunction', {
            MemorySize: 18446744073709551615n,
            Timeout: -9223372036854775808n,
        });

        for (const [name, engine] of engines) {
            const validation = engine.validateAwsCliCommand(request);
            expect(validation.status, name).toBe('VALIDATED');
            expect(validation.template, name).toBeInstanceOf(Uint8Array);
            const template = Buffer.from(validation.template).toString('utf8');
            expect(template, name).toContain('"MemorySize":18446744073709551615');
            expect(template, name).toContain('"Timeout":-9223372036854775808');
        }
    });

    it('marks unsupported request values conservatively instead of coercing them', () => {
        const supportedRequest = new AwsCliCommand('s3', 'CreateBucket', {
            Bucket: 'synthetic-bucket',
        });
        const unsupportedRequest = new AwsCliCommand('s3', 'CreateBucket', {
            Bucket: Symbol('not-a-bucket-name'),
        });

        for (const [name, engine] of engines) {
            const supported = engine.validateAwsCliCommand(supportedRequest);
            expect(supported.status, `${name}: supported control status`).toBe('VALIDATED');

            const validation = engine.validateAwsCliCommand(unsupportedRequest);
            expect(validation.status, name).toBe('SKIPPED');
            expect(validation.report, name).toBeNull();
            expect(validation.template, name).toBeNull();
        }
    });

    it('does not invoke object accessors', () => {
        let accessorInvoked = false;
        const state: Record<string, unknown> = Object.create(null);
        Object.defineProperty(state, 'accessor', {
            enumerable: true,
            get() {
                accessorInvoked = true;
                throw new Error('request accessors must not run');
            },
        });
        const request = new AwsCliCommand('s3', 'CreateBucket', { Bucket: state });

        for (const [name, engine] of engines) {
            const validation = engine.validateAwsCliCommand(request);
            expect(validation.status, name).toBe('SKIPPED');
            expect(validation.template, name).toBeNull();
        }
        expect(accessorInvoked).toBe(false);
    });

    it('does not invoke indexed array accessors', () => {
        let accessorInvoked = false;
        const state: unknown[] = [];
        Object.defineProperty(state, '0', {
            enumerable: true,
            get() {
                accessorInvoked = true;
                throw new Error('request accessors must not run');
            },
        });
        const request = new AwsCliCommand('s3', 'CreateBucket', { Bucket: state });

        for (const [name, engine] of engines) {
            const validation = engine.validateAwsCliCommand(request);
            expect(validation.status, name).toBe('SKIPPED');
            expect(validation.template, name).toBeNull();
        }
        expect(accessorInvoked).toBe(false);
    });

    it('skips cyclic request state conservatively', () => {
        const state: Record<string, unknown> = Object.create(null);
        state.cycle = state;
        const request = new AwsCliCommand('s3', 'CreateBucket', { Bucket: state });

        for (const [name, engine] of engines) {
            const validation = engine.validateAwsCliCommand(request);
            expect(validation.status, name).toBe('SKIPPED');
            expect(validation.template, name).toBeNull();
        }
    });

    it('bypasses caller-overridden Date and Uint8Array methods', () => {
        let overrideInvoked = false;
        const date = new Date('2024-01-02T03:04:05.000Z');
        Object.defineProperty(date, 'getTime', {
            get() {
                overrideInvoked = true;
                throw new Error('request overrides must not run');
            },
        });
        Object.defineProperty(date, 'toISOString', {
            get() {
                overrideInvoked = true;
                throw new Error('request overrides must not run');
            },
        });

        const expectedTemplateBody = Buffer.from('{"Resources":{"Bucket":{"Type":"AWS::S3::Bucket"}}}');
        const templateBody = new Uint8Array(expectedTemplateBody);
        Object.defineProperty(templateBody, Symbol.iterator, {
            get() {
                overrideInvoked = true;
                throw new Error('request overrides must not run');
            },
        });
        Object.defineProperty(templateBody, 'forEach', {
            get() {
                overrideInvoked = true;
                throw new Error('request overrides must not run');
            },
        });

        const dateRequest = new AwsCliCommand('lambda', 'CreateFunction', { Description: date });
        const bytesRequest = new AwsCliCommand('cloudformation', 'ValidateTemplate', {
            TemplateBody: templateBody,
        });
        for (const [name, engine] of engines) {
            const dateValidation = engine.validateAwsCliCommand(dateRequest);
            expect(dateValidation.status, name).toBe('VALIDATED');
            expect(Buffer.from(dateValidation.template).toString('utf8'), name).toContain('2024-01-02T03:04:05.000Z');

            const bytesValidation = engine.validateAwsCliCommand(bytesRequest);
            expect(bytesValidation.status, name).toBe('VALIDATED');
            expect(Buffer.from(bytesValidation.template), name).toEqual(expectedTemplateBody);
        }
        expect(overrideInvoked).toBe(false);
    });

    it('rejects invalid top-level parameter dictionaries without dropping keys', () => {
        expect(() => new AwsCliCommand('s3', 'CreateBucket', [] as unknown as Record<string, unknown>)).toThrow(
            'parameters must be a plain object',
        );

        const symbolParameters: Record<PropertyKey, unknown> = Object.create(null);
        symbolParameters[Symbol('Bucket')] = 'synthetic-bucket';
        expect(() => new AwsCliCommand('s3', 'CreateBucket', symbolParameters as Record<string, unknown>)).toThrow(
            'request parameter names must be strings',
        );
    });
});

// ── Additional schema overlays ──────────────────────────────────────────────

describe('additional schemas', () => {
    it('SchemaFile applies through the public config on all engines', () => {
        const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'cloudformation-validate-overlay-'));
        try {
            const templatePath = path.join(directory, 'template.yaml');
            const schemaPath = path.join(directory, 'schema.json');
            fs.writeFileSync(templatePath, TEMPLATE_WITH_OVERLAY_PROPERTY);
            fs.writeFileSync(schemaPath, LAMBDA_OVERLAY_SCHEMA);
            const template = new TemplateFile(templatePath);

            for (const [name, baseline, EngineType] of [
                ['rego', REGO, RegoEngine],
                ['cel', CEL, CelEngine],
                ['composite', COMPOSITE, CompositeEngine],
            ] as const) {
                expect(
                    baseline
                        .validateTemplate(template)
                        .diagnostics.some((diagnostic: any) => diagnostic.ruleId === 'F3002'),
                    `${name} baseline must report the unpublished property`,
                ).toBe(true);

                const engine = new EngineType({
                    schemaValidatorConfig: { additionalSchemas: [new SchemaFile(schemaPath)] },
                });
                const report = engine.validateTemplate(template);
                expect(
                    report.diagnostics.some((diagnostic: any) => diagnostic.ruleId === 'F3002'),
                    `${name} public config must apply the overlay`,
                ).toBe(false);
                engine.free();
            }
        } finally {
            fs.rmSync(directory, { recursive: true, force: true });
        }
    });
});

// ── Custom rules: 1 file, 1 rule ────────────────────────────────────────────

describe('custom rule', () => {
    it('listRules and validate match between engines with explicit values', () => {
        const cel = new CelEngine({
            customRules: [{ name: 'cel_custom.json', content: loadRule('cel_custom.json') }],
        });
        const rego = new RegoEngine({
            customRules: [{ name: 'rego_custom.rego', content: loadRule('rego_custom.rego') }],
        });
        // The composite runs the same CEL custom rule through its built-in engine.
        const composite = new CompositeEngine({
            celRules: [{ name: 'cel_custom.json', content: loadRule('cel_custom.json') }],
        });
        const engines = [
            ['cel', cel],
            ['rego', rego],
            ['composite', composite],
        ] as const;

        for (const [name, engine] of engines) {
            const report = (engine as any).validateTemplate(loadTemplate('bad/invalid_deletion_policy.yaml'));
            const customFindings = report.diagnostics.filter((d: any) => d.ruleId === 'CUSTOM001');
            expect(customFindings, `${name}: CUSTOM001 diagnostic must fire exactly once`).toHaveLength(1);
            const [d] = customFindings;
            expect(d.severity, name).toBe('ERROR');
            expect(d.source, name).toBe('CUSTOM');
            expect(d.entity?.logicalId, name).toBe('Bucket');
            expect(d.entity?.resourceType, name).toBe('AWS::S3::Bucket');
            expect(d.message, name).toBe('S3 bucket must have encryption configured');
            expect(
                report.diagnostics
                    .filter((finding: any) => finding.source === 'CUSTOM')
                    .map((finding: any) => finding.ruleId),
                name,
            ).toEqual(['CUSTOM001']);
        }

        const baselineCount = CEL.listRules().length;
        for (const [name, engine] of engines) {
            const rules = (engine as any).listRules();
            const c = rules.find((r: any) => r.id === 'CUSTOM001');
            expect(c, `${name}: CUSTOM001 must exist`).toBeDefined();
            expect(c.severity, name).toBe('ERROR');
            expect(c.origin, name).toBe('CUSTOM');
            expect(c.description, name).toBe('S3 bucket must have encryption configured');
            expect(rules.filter((r: any) => r.origin !== 'CUSTOM').length, name).toBe(baselineCount);
        }

        expect(cel.listRules()).toEqual(rego.listRules());
        expect(cel.listRules()).toEqual(composite.listRules());
        cel.free();
        rego.free();
        composite.free();
    });
});

// ── Invalid custom rules ────────────────────────────────────────────────────

describe('invalid custom rule', () => {
    it('fails engine construction with a catchable error naming the rule source', () => {
        expect(() => new RegoEngine({ customRules: [BROKEN_REGO_RULE] })).toThrow(BROKEN_REGO_RULE.name);
    });

    it('leaves a fresh engine able to validate after the failed construction', () => {
        expect(() => new RegoEngine({ customRules: [BROKEN_REGO_RULE] })).toThrow();

        const fresh = new RegoEngine();
        try {
            expect(fresh.validateTemplate(loadTemplate('good/minimal.yaml')).status).toBe('OK');
        } finally {
            fresh.free();
        }
    });
});

// ── Guard rules: 1 file, 1 rule ─────────────────────────────────────────────

describe('guard rule', () => {
    it('listRules and validate match between engines with explicit values', () => {
        const cel = new CelEngine({
            guardRules: [{ name: 'guard_encryption.guard', content: loadRule('guard_encryption.guard') }],
        });
        const rego = new RegoEngine({
            guardRules: [{ name: 'guard_encryption.guard', content: loadRule('guard_encryption.guard') }],
        });
        const composite = new CompositeEngine({
            guardRules: [{ name: 'guard_encryption.guard', content: loadRule('guard_encryption.guard') }],
        });

        const baselineCount = CEL.listRules().length;
        for (const [name, engine] of [
            ['cel', cel],
            ['rego', rego],
            ['composite', composite],
        ] as const) {
            const rules = (engine as any).listRules();
            const g = rules.find((r: any) => r.id === 'check_bucket_encryption');
            expect(g, `${name}: check_bucket_encryption must exist`).toBeDefined();
            expect(g.severity, name).toBe('ERROR');
            expect(g.origin, name).toBe('GUARD');
            expect(g.description, name).toBe('S3 bucket must have encryption configured');
            expect(rules.filter((r: any) => r.origin !== 'GUARD').length, name).toBe(baselineCount);

            const report = (engine as any).validateTemplate(loadTemplate('bad/invalid_deletion_policy.yaml'));
            const guardFindings = report.diagnostics.filter(
                (finding: any) => finding.ruleId === 'check_bucket_encryption',
            );
            expect(guardFindings, `${name}: check_bucket_encryption must fire exactly once`).toHaveLength(1);
            const [d] = guardFindings;
            expect(d.severity, name).toBe('ERROR');
            expect(d.source, name).toBe('GUARD');
            expect(d.entity?.logicalId, name).toBe('Bucket');
            expect(d.message, name).toBe('S3 bucket must have encryption configured');
        }

        expect(cel.listRules()).toEqual(rego.listRules());
        expect(composite.listRules()).toEqual(rego.listRules());
        cel.free();
        rego.free();
        composite.free();
    });
});

// ── Combined: 1 custom file + 1 guard file ──────────────────────────────────

describe('single combined custom + guard', () => {
    it('listRules and validate match between engines with explicit values', () => {
        const cel = new CelEngine({
            customRules: [{ name: 'cel_custom.json', content: loadRule('cel_custom.json') }],
            guardRules: [{ name: 'guard_encryption.guard', content: loadRule('guard_encryption.guard') }],
        });
        const rego = new RegoEngine({
            customRules: [{ name: 'rego_custom.rego', content: loadRule('rego_custom.rego') }],
            guardRules: [{ name: 'guard_encryption.guard', content: loadRule('guard_encryption.guard') }],
        });
        const composite = new CompositeEngine({
            celRules: [{ name: 'cel_custom.json', content: loadRule('cel_custom.json') }],
            guardRules: [{ name: 'guard_encryption.guard', content: loadRule('guard_encryption.guard') }],
        });

        // Rego discovers custom rule metadata during evaluation.
        rego.validateTemplate(loadTemplate('bad/invalid_deletion_policy.yaml'));

        for (const [name, engine] of [
            ['cel', cel],
            ['rego', rego],
            ['composite', composite],
        ] as const) {
            const rules = (engine as any).listRules();
            expect(rules.find((r: any) => r.id === 'CUSTOM001')?.origin).toBe('CUSTOM');
            expect(rules.find((r: any) => r.id === 'check_bucket_encryption')?.origin).toBe('GUARD');
            const ids = rules.map((r: any) => r.id);
            expect(ids).toEqual([...ids].sort());
        }

        expect(cel.listRules()).toEqual(rego.listRules());
        expect(cel.listRules()).toEqual(composite.listRules());
        cel.free();
        rego.free();
        composite.free();
    });
});

// ── Multi: 2 custom rules + 2 guard files (1 rule + 2 rules) ────────────────

describe('multi combined custom + guard', () => {
    it('listRules match between engines with explicit values for all rules', () => {
        const cel = new CelEngine({
            customRules: [{ name: 'cel_multi_custom.json', content: loadRule('cel_multi_custom.json') }],
            guardRules: [
                { name: 'guard_encryption.guard', content: loadRule('guard_encryption.guard') },
                { name: 'guard_multi.guard', content: loadRule('guard_multi.guard') },
            ],
        });
        const rego = new RegoEngine({
            customRules: [{ name: 'rego_multi_custom.rego', content: loadRule('rego_multi_custom.rego') }],
            guardRules: [
                { name: 'guard_encryption.guard', content: loadRule('guard_encryption.guard') },
                { name: 'guard_multi.guard', content: loadRule('guard_multi.guard') },
            ],
        });
        const composite = new CompositeEngine({
            celRules: [{ name: 'cel_multi_custom.json', content: loadRule('cel_multi_custom.json') }],
            guardRules: [
                { name: 'guard_encryption.guard', content: loadRule('guard_encryption.guard') },
                { name: 'guard_multi.guard', content: loadRule('guard_multi.guard') },
            ],
        });

        // Rego discovers custom rule metadata during evaluation.
        rego.validateTemplate(loadTemplate('bad/invalid_deletion_policy.yaml'));

        for (const [name, engine] of [
            ['cel', cel],
            ['rego', rego],
            ['composite', composite],
        ] as const) {
            const rules = (engine as any).listRules();

            const c1 = rules.find((r: any) => r.id === 'CUSTOM010');
            expect(c1, `${name}: CUSTOM010`).toBeDefined();
            expect(c1.severity).toBe('ERROR');
            expect(c1.origin).toBe('CUSTOM');
            expect(c1.description).toBe('S3 bucket must have versioning enabled');

            const c2 = rules.find((r: any) => r.id === 'CUSTOM011');
            expect(c2, `${name}: CUSTOM011`).toBeDefined();
            expect(c2.severity).toBe('WARN');
            expect(c2.origin).toBe('CUSTOM');
            expect(c2.description).toBe('S3 bucket should have lifecycle rules configured');

            const enc = rules.find((r: any) => r.id === 'check_bucket_encryption');
            expect(enc, `${name}: check_bucket_encryption`).toBeDefined();
            expect(enc.origin).toBe('GUARD');
            expect(enc.description).toBe('S3 bucket must have encryption configured');

            const ver = rules.find((r: any) => r.id === 'check_bucket_versioning');
            expect(ver, `${name}: check_bucket_versioning`).toBeDefined();
            expect(ver.origin).toBe('GUARD');
            expect(ver.description).toBe('S3 bucket must have versioning enabled');

            const lc = rules.find((r: any) => r.id === 'check_bucket_lifecycle');
            expect(lc, `${name}: check_bucket_lifecycle`).toBeDefined();
            expect(lc.origin).toBe('GUARD');
            expect(lc.description).toBe('S3 bucket should have lifecycle rules configured');

            const ids = rules.map((r: any) => r.id);
            expect(ids).toEqual([...ids].sort());
        }

        expect(cel.listRules()).toEqual(rego.listRules());
        expect(cel.listRules()).toEqual(composite.listRules());
        cel.free();
        rego.free();
        composite.free();
    });
});

function stripEnrichmentFields(report: any): unknown {
    const clone = JSON.parse(JSON.stringify(report));
    if (clone.diagnostics) {
        for (const d of clone.diagnostics) {
            for (const field of ENRICHMENT_DIAGNOSTIC_FIELDS) {
                delete d[field];
            }
        }
    }
    return clone;
}

describe('snapshot exclusion normalization', () => {
    it('removes only manifest rules and adjusts their severity counts', () => {
        const report = {
            diagnostics: [
                { ruleId: 'W4012', severity: 'WARN' },
                { ruleId: 'I4010', severity: 'INFO' },
                { ruleId: 'E3012', severity: 'ERROR' },
            ],
            metadata: {
                counts: { fatal: 0, errors: 1, warnings: 1, informational: 1, debug: 0 },
            },
        };

        const normalized: any = stripSnapshotExcludedFields(report);

        expect(normalized.diagnostics).toEqual([
            { ruleId: 'W4012', severity: 'WARN' },
            { ruleId: 'E3012', severity: 'ERROR' },
        ]);
        expect(normalized.metadata.counts).toEqual({
            fatal: 0,
            errors: 1,
            warnings: 1,
            informational: 0,
            debug: 0,
        });
    });
});

describe('snapshot validation', () => {
    function detailedTests(engineName: string, engine: any) {
        describe(`${engineName} detailed matches snapshot`, () => {
            for (const rel of EXPECTED_TEMPLATES) {
                it(rel, () => {
                    const actual = engine.validateTemplate(loadTemplate(rel), {
                        severityLevel: 'DEBUG',
                        detailLevel: 'DETAILED',
                    });
                    expect(stripSnapshotExcludedFields(actual, rel)).toEqual(
                        stripSnapshotExcludedFields(loadSnapshot(rel)),
                    );
                });
            }
        });
    }

    function standardTests(engineName: string, engine: any) {
        describe(`${engineName} standard matches snapshot`, () => {
            for (const rel of EXPECTED_TEMPLATES) {
                it(rel, () => {
                    const actual = engine.validateTemplate(loadTemplate(rel), {
                        severityLevel: 'DEBUG',
                        detailLevel: 'STANDARD',
                    });
                    expect(stripSnapshotExcludedFields(actual, rel)).toEqual(
                        stripSnapshotExcludedFields(stripEnrichmentFields(loadSnapshot(rel))),
                    );
                });
            }
        });
    }

    detailedTests('rego', REGO);
    standardTests('rego', REGO);
    detailedTests('cel', CEL);
    standardTests('cel', CEL);
    detailedTests('composite', COMPOSITE);
    standardTests('composite', COMPOSITE);
});

describe('report fields excluded from snapshot', () => {
    const REPORT_TEMPLATE = 'good/generic.yaml';

    it('performance is present with a timing metric per phase', () => {
        const report = REGO.validateTemplate(loadTemplate(REPORT_TEMPLATE), {
            severityLevel: 'DEBUG',
            detailLevel: 'DETAILED',
        });
        const phases = [
            'schemaInit',
            'engineInit',
            'modelBuild',
            'schemaValidate',
            'ruleEvaluation',
            'diagnosticFinalize',
            'validateTotal',
        ];
        expect(report.performance).toBeDefined();
        for (const phase of phases) {
            expect(typeof report.performance[phase].durationMs, `performance.${phase}.durationMs`).toBe('number');
            expect(report.performance[phase].durationMs, `performance.${phase}.durationMs`).toBeGreaterThanOrEqual(0);
        }
        expect(report.performance.validateTotal.durationMs, 'validateTotal must be recorded').toBeGreaterThan(0);
    });
});

describe('validateTemplate detail level', () => {
    const DETAIL_LEVEL_TEMPLATE = 'good/generic.yaml';

    for (const [engineName, engine] of [
        ['rego', REGO],
        ['cel', CEL],
        ['composite', COMPOSITE],
    ] as const) {
        it(`${engineName} defaults to DETAILED when detailLevel is omitted`, () => {
            const withDefault = engine.validateTemplate(loadTemplate(DETAIL_LEVEL_TEMPLATE), {
                severityLevel: 'DEBUG',
            });
            const explicitDetailed = engine.validateTemplate(loadTemplate(DETAIL_LEVEL_TEMPLATE), {
                severityLevel: 'DEBUG',
                detailLevel: 'DETAILED',
            });
            expect(withDefault.diagnostics.some((d: any) => d.ruleDescription !== undefined)).toBe(true);
            expect(stripSnapshotExcludedFields(withDefault)).toEqual(stripSnapshotExcludedFields(explicitDetailed));
        });

        it(`${engineName} STANDARD omits the enrichment fields that DETAILED includes`, () => {
            const detailed = engine.validateTemplate(loadTemplate(DETAIL_LEVEL_TEMPLATE), {
                severityLevel: 'DEBUG',
                detailLevel: 'DETAILED',
            });
            const standard = engine.validateTemplate(loadTemplate(DETAIL_LEVEL_TEMPLATE), {
                severityLevel: 'DEBUG',
                detailLevel: 'STANDARD',
            });
            expect(detailed.diagnostics.some((d: any) => d.ruleDescription !== undefined)).toBe(true);
            expect(standard.diagnostics.every((d: any) => d.ruleDescription === undefined)).toBe(true);
        });

        it(`${engineName} STANDARD omits the parse-phase field a DETAILED parse error carries`, () => {
            const detailed = engine.validateTemplate(loadTemplate('empty.yaml'), {
                severityLevel: 'DEBUG',
                detailLevel: 'DETAILED',
            });
            const standard = engine.validateTemplate(loadTemplate('empty.yaml'), {
                severityLevel: 'DEBUG',
                detailLevel: 'STANDARD',
            });
            expect(detailed.diagnostics[0].ruleId).toBe('F1101');
            expect(detailed.diagnostics[0].phase).toBe('PARSE');
            expect(standard.diagnostics[0].ruleId).toBe('F1101');
            expect(standard.diagnostics[0].phase).toBeUndefined();
        });
    }
});

describe('deprecated validateStandard and validateDetailed', () => {
    const COMPAT_TEMPLATE = 'good/generic.yaml';

    for (const [engineName, engine] of [
        ['rego', REGO],
        ['cel', CEL],
        ['composite', COMPOSITE],
    ] as const) {
        it(`${engineName} validateStandard matches validateTemplate at STANDARD`, () => {
            const compat = engine.validateStandard(loadTemplate(COMPAT_TEMPLATE), { severityLevel: 'DEBUG' });
            const canonical = engine.validateTemplate(loadTemplate(COMPAT_TEMPLATE), {
                severityLevel: 'DEBUG',
                detailLevel: 'STANDARD',
            });
            expect(compat.diagnostics.length).toBeGreaterThan(0);
            expect(stripSnapshotExcludedFields(compat)).toEqual(stripSnapshotExcludedFields(canonical));
        });

        it(`${engineName} validateDetailed matches validateTemplate at DETAILED`, () => {
            const compat = engine.validateDetailed(loadTemplate(COMPAT_TEMPLATE), { severityLevel: 'DEBUG' });
            const canonical = engine.validateTemplate(loadTemplate(COMPAT_TEMPLATE), {
                severityLevel: 'DEBUG',
                detailLevel: 'DETAILED',
            });
            expect(compat.diagnostics.some((d: any) => d.ruleDescription !== undefined)).toBe(true);
            expect(stripSnapshotExcludedFields(compat)).toEqual(stripSnapshotExcludedFields(canonical));
        });

        it(`${engineName} validateStandard overrides a DETAILED detailLevel in config`, () => {
            const report = engine.validateStandard(loadTemplate(COMPAT_TEMPLATE), {
                severityLevel: 'DEBUG',
                detailLevel: 'DETAILED',
            });
            expect(report.diagnostics.length).toBeGreaterThan(0);
            expect(report.diagnostics.every((d: any) => d.ruleDescription === undefined)).toBe(true);
        });

        it(`${engineName} validateDetailed overrides a STANDARD detailLevel in config`, () => {
            const report = engine.validateDetailed(loadTemplate(COMPAT_TEMPLATE), {
                severityLevel: 'DEBUG',
                detailLevel: 'STANDARD',
            });
            expect(report.diagnostics.some((d: any) => d.ruleDescription !== undefined)).toBe(true);
        });

        it(`${engineName} validateStandard and validateDetailed accept an omitted config`, () => {
            const standard = engine.validateStandard(loadTemplate(COMPAT_TEMPLATE));
            const detailed = engine.validateDetailed(loadTemplate(COMPAT_TEMPLATE));
            expect(stripSnapshotExcludedFields(standard)).toEqual(
                stripSnapshotExcludedFields(
                    engine.validateTemplate(loadTemplate(COMPAT_TEMPLATE), { detailLevel: 'STANDARD' }),
                ),
            );
            expect(stripSnapshotExcludedFields(detailed)).toEqual(
                stripSnapshotExcludedFields(engine.validateTemplate(loadTemplate(COMPAT_TEMPLATE))),
            );
        });
    }

    it('preserves the remaining config options while forcing the detail level', () => {
        const filtered = REGO.validateStandard(loadTemplate(COMPAT_TEMPLATE), { severityLevel: 'ERROR' });
        const unfiltered = REGO.validateStandard(loadTemplate(COMPAT_TEMPLATE), { severityLevel: 'DEBUG' });
        expect(filtered.metadata.severityLevel).toBe('ERROR');
        expect(filtered.diagnostics.length).toBeLessThan(unfiltered.diagnostics.length);
    });
});

describe('WASM lifecycle boundary', () => {
    it('emits a literal CommonJS bridge dependency for bundlers', () => {
        const wrapperSource = fs.readFileSync(path.resolve(__dirname, '../dist/index.js'), 'utf8');

        expect(wrapperSource).toMatch(/require\(['"]\.\/bindings_wasm['"]\)/);
    });

    it('rejects accessor-backed configuration before entering WASM and keeps the engine usable', () => {
        const engine = new CelEngine();
        const config = Object.create(null);
        Object.defineProperty(config, 'include', {
            enumerable: true,
            get() {
                throw new TypeError('config getter must not run inside WASM');
            },
        });

        expect(() => engine.validateTemplate(new TemplateContent('Resources: {}'), config)).toThrow(
            'validation config.include must be a value property',
        );
        expect(engine.validateTemplate(new TemplateContent('Resources: {}')).status).toBe('OK');
        engine.free();
    });

    it('validates every template byte when a Uint8Array shadows its length', () => {
        const templateText = 'Resources:\n  Bucket:\n    Type: AWS::S3::Bucket\n';
        const shadowedLength = new TextEncoder().encode(templateText);
        Object.defineProperty(shadowedLength, 'length', { value: 1 });

        const report = CEL.validateTemplate(new TemplateContent(shadowedLength));

        expect(report.metadata.resourcesScanned).toBe(1);
        expect(report.diagnostics).toEqual(CEL.validateTemplate(new TemplateContent(templateText)).diagnostics);
        expect(CEL.validateTemplate(new TemplateContent('Resources: {}')).status).toBe('OK');
    });

    it('makes free idempotent and rejects use after free without entering WASM', () => {
        const engine = new CelEngine();
        engine.free();
        engine.free();

        expect(() => engine.listRules()).toThrow('CelEngine has been freed');
    });
});

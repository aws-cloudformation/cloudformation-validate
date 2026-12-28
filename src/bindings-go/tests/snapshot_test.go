// Snapshot validation, mirroring the wasm and JVM suites: every template in
// the corpus is validated through every engine at both detail levels, and the
// result must match resources/expected/validation_reports*.json chunks exactly
// (up to the fields the snapshot file intentionally excludes). Reports round-trip
// through the typed Go structs before comparison, so this also proves the Go
// type surface is faithful to the serialized report shape.
package cfnvalidate_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	cfnvalidate "github.com/aws-cloudformation/cloudformation-validate/src/bindings-go/go"
)

const chunkPrefix = "validation_reports"
const chunkExtension = ".json"

// Enrichment fields present only at the DETAILED detail level; stripped from the
// snapshot entry when comparing at STANDARD.
var enrichmentDiagnosticFields = []string{"documentationUrl", "context", "ruleDescription", "phase", "section"}

var templatesRoot = filepath.Join(workspaceDir, "resources", "templates")
var snapshotExcludedRuleIDs = loadSnapshotExcludedRuleIDs()

var severityCountFields = map[string]string{
	"FATAL": "fatal",
	"ERROR": "errors",
	"WARN":  "warnings",
	"INFO":  "informational",
	"DEBUG": "debug",
}

func loadSnapshotExcludedRuleIDs() map[string]struct{} {
	manifestPath := filepath.Join(workspaceDir, "resources", "expected", "snapshot_excluded_rule_ids.txt")
	contents, err := os.ReadFile(manifestPath)
	if err != nil {
		panic("reading snapshot exclusion manifest: " + err.Error())
	}
	lines := strings.Split(strings.ReplaceAll(string(contents), "\r\n", "\n"), "\n")
	excluded := make(map[string]struct{}, len(lines))
	for _, line := range lines {
		ruleID := strings.TrimSpace(line)
		if ruleID != "" {
			excluded[ruleID] = struct{}{}
		}
	}
	if len(excluded) == 0 {
		panic("snapshot exclusion manifest is empty: " + manifestPath)
	}
	return excluded
}

func discoverSnapshotTemplates(t *testing.T) []string {
	t.Helper()
	var templates []string
	err := filepath.WalkDir(templatesRoot, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		switch filepath.Ext(entry.Name()) {
		case ".yaml", ".yml", ".json":
			rel, relErr := filepath.Rel(templatesRoot, path)
			if relErr != nil {
				return relErr
			}
			templates = append(templates, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("discovering templates: %v", err)
	}
	sort.Strings(templates)
	return templates
}

func loadSnapshots(t *testing.T) map[string]map[string]any {
	t.Helper()
	expectedDir := filepath.Join(workspaceDir, "resources", "expected")
	entries, err := os.ReadDir(expectedDir)
	if err != nil {
		t.Fatalf("reading expected directory: %v", err)
	}

	type chunk struct {
		index int
		path  string
	}
	var chunks []chunk
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, chunkPrefix) || !strings.HasSuffix(name, chunkExtension) {
			continue
		}
		indexStr := strings.TrimPrefix(strings.TrimSuffix(name, chunkExtension), chunkPrefix)
		if indexStr == "" {
			continue // skip legacy validation_reports.json
		}
		if len(indexStr) > 1 && indexStr[0] == '0' {
			continue
		}
		if indexStr == "0" {
			continue
		}
		idx, parseErr := strconv.Atoi(indexStr)
		if parseErr != nil || idx < 1 {
			continue
		}
		chunks = append(chunks, chunk{index: idx, path: filepath.Join(expectedDir, name)})
	}
	if len(chunks) == 0 {
		t.Fatalf("no snapshot chunk files (%sN%s) found in %s", chunkPrefix, chunkExtension, expectedDir)
	}
	sort.Slice(chunks, func(i, j int) bool { return chunks[i].index < chunks[j].index })

	for i, c := range chunks {
		if c.index != i+1 {
			t.Fatalf("non-contiguous snapshot chunk sequence: expected index %d but found %d", i+1, c.index)
		}
	}

	snapshots := make(map[string]map[string]any)
	for _, c := range chunks {
		content, readErr := os.ReadFile(c.path)
		if readErr != nil {
			t.Fatalf("reading snapshot chunk %s: %v", filepath.Base(c.path), readErr)
		}
		var chunkData map[string]map[string]any
		if err := json.Unmarshal(content, &chunkData); err != nil {
			t.Fatalf("decoding snapshot chunk %s: %v", filepath.Base(c.path), err)
		}
		if chunkData == nil {
			t.Fatalf("snapshot chunk %s decoded to nil (JSON null), not an object", filepath.Base(c.path))
		}
		for key, value := range chunkData {
			if _, exists := snapshots[key]; exists {
				t.Fatalf("duplicate template key %q in chunk %s", key, filepath.Base(c.path))
			}
			snapshots[key] = value
		}
	}
	return snapshots
}

func excludeSnapshotRules(report map[string]any) {
	diagnostics, ok := report["diagnostics"].([]any)
	if !ok {
		panic("report has no diagnostics array")
	}
	retained := make([]any, 0, len(diagnostics))
	removedSeverities := make([]string, 0)
	for _, entry := range diagnostics {
		diagnostic, ok := entry.(map[string]any)
		if !ok {
			panic("report diagnostics contains a non-object entry")
		}
		ruleID, _ := diagnostic["ruleId"].(string)
		if _, excluded := snapshotExcludedRuleIDs[ruleID]; !excluded {
			retained = append(retained, entry)
			continue
		}
		severity, ok := diagnostic["severity"].(string)
		if !ok {
			panic("excluded diagnostic has no string severity")
		}
		removedSeverities = append(removedSeverities, severity)
	}
	report["diagnostics"] = retained
	if len(removedSeverities) == 0 {
		return
	}
	metadata, ok := report["metadata"].(map[string]any)
	if !ok {
		panic("report has no metadata object")
	}
	counts, ok := metadata["counts"].(map[string]any)
	if !ok {
		panic("report has no metadata.counts object")
	}
	for _, severity := range removedSeverities {
		countField, ok := severityCountFields[severity]
		if !ok {
			panic("excluded diagnostic has unsupported severity: " + severity)
		}
		currentCount, ok := counts[countField].(float64)
		if !ok || currentCount < 1 {
			panic("metadata.counts does not account for excluded " + severity + " diagnostic")
		}
		counts[countField] = currentCount - 1
	}
}

// stripSnapshotExcludedFields removes diagnostics and report fields excluded
// from snapshots, adjusts counts, and normalizes filePath.
func stripSnapshotExcludedFields(report map[string]any, filePath string) map[string]any {
	excludeSnapshotRules(report)
	if filePath != "" {
		report["filePath"] = filePath
	}
	delete(report, "version")
	delete(report, "performance")
	if metadata, ok := report["metadata"].(map[string]any); ok {
		delete(metadata, "rulesEvaluated")
		delete(metadata, "cfnLintVersion")
		delete(metadata, "resourceSchemaVersion")
		delete(metadata, "suppressed")
	}
	return report
}

func stripEnrichmentFields(report map[string]any) map[string]any {
	diagnostics, ok := report["diagnostics"].([]any)
	if !ok {
		return report
	}
	for _, entry := range diagnostics {
		if d, ok := entry.(map[string]any); ok {
			for _, field := range enrichmentDiagnosticFields {
				delete(d, field)
			}
		}
	}
	return report
}

// toComparable round-trips a typed report through JSON into the same generic
// shape as the snapshot entries.
func toComparable(t *testing.T, report any) map[string]any {
	t.Helper()
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshaling report: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("re-decoding report: %v", err)
	}
	return out
}

func cloneSnapshotEntry(t *testing.T, entry map[string]any) map[string]any {
	t.Helper()
	data, err := json.Marshal(entry)
	if err != nil {
		t.Fatalf("cloning snapshot entry: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("cloning snapshot entry: %v", err)
	}
	return out
}

func diffJSON(t *testing.T, rel string, actual, expected map[string]any) {
	t.Helper()
	if reflect.DeepEqual(actual, expected) {
		return
	}
	actualJSON, _ := json.MarshalIndent(actual, "", " ")
	expectedJSON, _ := json.MarshalIndent(expected, "", " ")
	t.Errorf("%s: report does not match snapshot\n--- actual ---\n%s\n--- expected ---\n%s", rel, actualJSON, expectedJSON)
}

func TestStripSnapshotExcludedFieldsRemovesOnlyManifestRulesAndAdjustsCounts(t *testing.T) {
	report := map[string]any{
		"diagnostics": []any{
			map[string]any{"ruleId": "W4012", "severity": "WARN"},
			map[string]any{"ruleId": "I4010", "severity": "INFO"},
			map[string]any{"ruleId": "E3012", "severity": "ERROR"},
		},
		"metadata": map[string]any{
			"counts": map[string]any{
				"fatal":         float64(0),
				"errors":        float64(1),
				"warnings":      float64(1),
				"informational": float64(1),
				"debug":         float64(0),
			},
		},
	}

	normalized := stripSnapshotExcludedFields(report, "")

	diagnostics := normalized["diagnostics"].([]any)
	if len(diagnostics) != 2 || diagnostics[0].(map[string]any)["ruleId"] != "W4012" || diagnostics[1].(map[string]any)["ruleId"] != "E3012" {
		t.Fatalf("unexpected normalized diagnostics: %#v", diagnostics)
	}
	counts := normalized["metadata"].(map[string]any)["counts"].(map[string]any)
	if counts["warnings"] != float64(1) || counts["informational"] != float64(0) || counts["errors"] != float64(1) {
		t.Fatalf("unexpected normalized counts: %#v", counts)
	}
}

func TestSnapshotValidation(t *testing.T) {
	templates := discoverSnapshotTemplates(t)
	if len(templates) == 0 {
		t.Fatal("no templates discovered")
	}
	snapshots := loadSnapshots(t)
	debugDetailed := &cfnvalidate.ValidateConfig{
		SeverityLevel: cfnvalidate.SeverityDebug,
		DetailLevel:   cfnvalidate.DetailLevelDetailed,
	}
	debugStandard := &cfnvalidate.ValidateConfig{
		SeverityLevel: cfnvalidate.SeverityDebug,
		DetailLevel:   cfnvalidate.DetailLevelStandard,
	}

	for engineName, engine := range allEngines(t) {
		t.Run(engineName+" detailed matches snapshot", func(t *testing.T) {
			for _, rel := range templates {
				expected, ok := snapshots[rel]
				if !ok {
					t.Errorf("%s: missing snapshot entry", rel)
					continue
				}
				report, err := engine.ValidateTemplateFile(filepath.Join(templatesRoot, rel), debugDetailed)
				if err != nil {
					t.Errorf("%s: validation failed: %v", rel, err)
					continue
				}
				actual := stripSnapshotExcludedFields(toComparable(t, report), rel)
				want := stripSnapshotExcludedFields(cloneSnapshotEntry(t, expected), "")
				diffJSON(t, rel, actual, want)
			}
		})

		t.Run(engineName+" standard matches snapshot", func(t *testing.T) {
			for _, rel := range templates {
				expected, ok := snapshots[rel]
				if !ok {
					t.Errorf("%s: missing snapshot entry", rel)
					continue
				}
				report, err := engine.ValidateTemplateFile(filepath.Join(templatesRoot, rel), debugStandard)
				if err != nil {
					t.Errorf("%s: validation failed: %v", rel, err)
					continue
				}
				actual := stripSnapshotExcludedFields(toComparable(t, report), rel)
				want := stripEnrichmentFields(stripSnapshotExcludedFields(cloneSnapshotEntry(t, expected), ""))
				diffJSON(t, rel, actual, want)
			}
		})
	}
}

func TestPerformanceMetricsPresent(t *testing.T) {
	engine := mustEngine(t, cfnvalidate.NewRegoEngine, nil)
	report, err := engine.ValidateTemplateFile(filepath.Join(templatesRoot, "good", "generic.yaml"), nil)
	if err != nil {
		t.Fatalf("validation failed: %v", err)
	}
	phases := map[string]cfnvalidate.PhaseMetric{
		"schemaInit":         report.Performance.SchemaInit,
		"engineInit":         report.Performance.EngineInit,
		"modelBuild":         report.Performance.ModelBuild,
		"schemaValidate":     report.Performance.SchemaValidate,
		"ruleEvaluation":     report.Performance.RuleEvaluation,
		"diagnosticFinalize": report.Performance.DiagnosticFinalize,
		"validateTotal":      report.Performance.ValidateTotal,
	}
	for name, metric := range phases {
		if metric.DurationMs < 0 {
			t.Errorf("performance.%s.durationMs = %v, want >= 0", name, metric.DurationMs)
		}
	}
	if report.Performance.ValidateTotal.DurationMs == 0 {
		t.Error("validateTotal duration must be recorded")
	}
}

func TestEmptyTemplateReportsFatalParseRule(t *testing.T) {
	for name, engine := range allEngines(t) {
		report, err := engine.ValidateTemplateFile(filepath.Join(templatesRoot, "empty.yaml"), nil)
		if err != nil {
			t.Fatalf("%s: validation failed: %v", name, err)
		}
		if report.Status != cfnvalidate.StatusError {
			t.Errorf("%s: status = %s, want ERROR", name, report.Status)
		}
		if len(report.Diagnostics) == 0 || report.Diagnostics[0].RuleID != "F1101" ||
			report.Diagnostics[0].Severity != cfnvalidate.SeverityFatal {
			t.Errorf("%s: first diagnostic must be FATAL F1101, got %+v", name, report.Diagnostics)
		}
	}
}

func TestTemplateModelSections(t *testing.T) {
	minimal, err := os.ReadFile(filepath.Join(templatesRoot, "good", "minimal.yaml"))
	if err != nil {
		t.Fatalf("reading minimal.yaml: %v", err)
	}
	model, err := cfnvalidate.ParseTemplate(minimal)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	defer model.Destroy()
	if v := model.FormatVersion(); v == nil || *v != "2010-09-09" {
		t.Errorf("formatVersion = %v, want 2010-09-09", v)
	}
	resourcesJSON, err := model.Resources()
	if err != nil {
		t.Fatalf("Resources failed: %v", err)
	}
	var resources map[string]any
	if err := json.Unmarshal(resourcesJSON, &resources); err != nil {
		t.Fatalf("decoding resources: %v", err)
	}
	if _, ok := resources["IamPipeline"]; !ok {
		t.Error("minimal.yaml must contain IamPipeline resource")
	}
	if transforms, _ := model.Transforms(); len(transforms) != 0 {
		t.Errorf("transforms = %v, want none", transforms)
	}

	generic, err := os.ReadFile(filepath.Join(templatesRoot, "good", "generic.yaml"))
	if err != nil {
		t.Fatalf("reading generic.yaml: %v", err)
	}
	genericModel, err := cfnvalidate.ParseTemplate(generic)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	defer genericModel.Destroy()
	if d := genericModel.Description(); d == nil || *d != "A sample template" {
		t.Errorf("description = %v, want 'A sample template'", d)
	}
	conditions, err := genericModel.Conditions()
	if err != nil {
		t.Fatalf("Conditions failed: %v", err)
	}
	if !containsString(conditions, "ProdVolumeSize") {
		t.Errorf("conditions = %v, want ProdVolumeSize", conditions)
	}
	outputsJSON, err := genericModel.Outputs()
	if err != nil {
		t.Fatalf("Outputs failed: %v", err)
	}
	var outputs map[string]any
	if err := json.Unmarshal(outputsJSON, &outputs); err != nil {
		t.Fatalf("decoding outputs: %v", err)
	}
	if _, ok := outputs["ElasticIP"]; !ok {
		t.Error("generic.yaml outputs must contain ElasticIP")
	}
	diagnosticJSON, err := genericModel.DiagnosticModel()
	if err != nil {
		t.Fatalf("DiagnosticModel failed: %v", err)
	}
	var diagnostic map[string]any
	if err := json.Unmarshal(diagnosticJSON, &diagnostic); err != nil {
		t.Fatalf("decoding diagnostic model: %v", err)
	}
	for _, section := range []string{"template", "resources"} {
		if _, ok := diagnostic[section]; !ok {
			t.Errorf("diagnostic model must contain %q section", section)
		}
	}

	malformed, err := os.ReadFile(filepath.Join(templatesRoot, "malformed.yaml"))
	if err != nil {
		t.Fatalf("reading malformed.yaml: %v", err)
	}
	if _, err := cfnvalidate.ParseTemplate(malformed); err == nil {
		t.Error("malformed YAML must fail to parse")
	}
}

func containsString(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

func TestSingleCombinedCustomAndGuardRuleListings(t *testing.T) {
	guardRule := cfnvalidate.ExternalRuleSource{
		Name: "guard_encryption.guard", Content: loadRule(t, "guard_encryption.guard"),
	}
	celCustomRule := cfnvalidate.ExternalRuleSource{
		Name: "cel_custom.json", Content: loadRule(t, "cel_custom.json"),
	}
	regoCustomRule := cfnvalidate.ExternalRuleSource{
		Name: "rego_custom.rego", Content: loadRule(t, "rego_custom.rego"),
	}
	cel := mustEngine(t, cfnvalidate.NewCelEngine, &cfnvalidate.EngineConfig{
		CustomRules: []cfnvalidate.ExternalRuleSource{celCustomRule},
		GuardRules:  []cfnvalidate.ExternalRuleSource{guardRule},
	})
	rego := mustEngine(t, cfnvalidate.NewRegoEngine, &cfnvalidate.EngineConfig{
		CustomRules: []cfnvalidate.ExternalRuleSource{regoCustomRule},
		GuardRules:  []cfnvalidate.ExternalRuleSource{guardRule},
	})
	composite := mustCompositeEngine(t, &cfnvalidate.CompositeEngineConfig{
		CelRules:   []cfnvalidate.ExternalRuleSource{celCustomRule},
		GuardRules: []cfnvalidate.ExternalRuleSource{guardRule},
	})

	if _, err := rego.ValidateTemplateFile(filepath.Join(templatesRoot, "bad", "invalid_deletion_policy.yaml"), nil); err != nil {
		t.Fatalf("rego warm-up validation failed: %v", err)
	}

	listings := map[string][]cfnvalidate.RuleInfo{}
	for name, engine := range map[string]*cfnvalidate.Engine{"cel": cel, "rego": rego, "composite": composite} {
		rules, err := engine.ListRules()
		if err != nil {
			t.Fatalf("%s: ListRules failed: %v", name, err)
		}
		if !sort.SliceIsSorted(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID }) {
			t.Errorf("%s: rules must be sorted by id", name)
		}
		byID := map[string]cfnvalidate.RuleInfo{}
		for _, rule := range rules {
			byID[rule.ID] = rule
		}
		customRule, ok := byID["CUSTOM001"]
		if !ok {
			t.Errorf("%s: CUSTOM001 must be listed", name)
		} else if customRule.Origin != cfnvalidate.RuleOriginCustom {
			t.Errorf("%s: CUSTOM001 origin = %s, want CUSTOM", name, customRule.Origin)
		}
		guardListing, ok := byID["check_bucket_encryption"]
		if !ok {
			t.Errorf("%s: check_bucket_encryption must be listed", name)
		} else if guardListing.Origin != cfnvalidate.RuleOriginGuard {
			t.Errorf("%s: check_bucket_encryption origin = %s, want GUARD", name, guardListing.Origin)
		}
		listings[name] = rules
	}

	celJSON, err := json.Marshal(listings["cel"])
	if err != nil {
		t.Fatalf("marshaling CEL rules: %v", err)
	}
	for _, name := range []string{"rego", "composite"} {
		otherJSON, err := json.Marshal(listings[name])
		if err != nil {
			t.Fatalf("marshaling %s rules: %v", name, err)
		}
		if string(otherJSON) != string(celJSON) {
			t.Errorf("%s must list rules identical to cel", name)
		}
	}
}

func TestCombinedCustomAndGuardRuleListings(t *testing.T) {
	celConfig := &cfnvalidate.EngineConfig{
		CustomRules: []cfnvalidate.ExternalRuleSource{{Name: "cel_multi_custom.json", Content: loadRule(t, "cel_multi_custom.json")}},
		GuardRules: []cfnvalidate.ExternalRuleSource{
			{Name: "guard_encryption.guard", Content: loadRule(t, "guard_encryption.guard")},
			{Name: "guard_multi.guard", Content: loadRule(t, "guard_multi.guard")},
		},
	}
	regoConfig := &cfnvalidate.EngineConfig{
		CustomRules: []cfnvalidate.ExternalRuleSource{{Name: "rego_multi_custom.rego", Content: loadRule(t, "rego_multi_custom.rego")}},
		GuardRules: []cfnvalidate.ExternalRuleSource{
			{Name: "guard_encryption.guard", Content: loadRule(t, "guard_encryption.guard")},
			{Name: "guard_multi.guard", Content: loadRule(t, "guard_multi.guard")},
		},
	}
	cel := mustEngine(t, cfnvalidate.NewCelEngine, celConfig)
	rego := mustEngine(t, cfnvalidate.NewRegoEngine, regoConfig)
	// The composite takes the same CEL custom rules (run by its built-in CEL
	// engine) and the same Guard rules (run by its external engine), so it must
	// list exactly what the standalone engines list.
	composite := mustCompositeEngine(t, &cfnvalidate.CompositeEngineConfig{
		CelRules:   celConfig.CustomRules,
		GuardRules: celConfig.GuardRules,
	})

	// Rego discovers custom rule metadata during evaluation.
	if _, err := rego.ValidateTemplateFile(filepath.Join(templatesRoot, "bad", "invalid_deletion_policy.yaml"), nil); err != nil {
		t.Fatalf("rego warm-up validation failed: %v", err)
	}

	type expectedRule struct {
		severity    cfnvalidate.Severity
		origin      cfnvalidate.RuleOrigin
		description string
	}
	expected := map[string]expectedRule{
		"CUSTOM010":               {cfnvalidate.SeverityError, cfnvalidate.RuleOriginCustom, "S3 bucket must have versioning enabled"},
		"CUSTOM011":               {cfnvalidate.SeverityWarn, cfnvalidate.RuleOriginCustom, "S3 bucket should have lifecycle rules configured"},
		"check_bucket_encryption": {"", cfnvalidate.RuleOriginGuard, "S3 bucket must have encryption configured"},
		"check_bucket_versioning": {"", cfnvalidate.RuleOriginGuard, "S3 bucket must have versioning enabled"},
		"check_bucket_lifecycle":  {"", cfnvalidate.RuleOriginGuard, "S3 bucket should have lifecycle rules configured"},
	}

	lists := map[string][]cfnvalidate.RuleInfo{}
	for name, engine := range map[string]*cfnvalidate.Engine{"cel": cel, "rego": rego, "composite": composite} {
		rules, err := engine.ListRules()
		if err != nil {
			t.Fatalf("%s: ListRules failed: %v", name, err)
		}
		if !sort.SliceIsSorted(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID }) {
			t.Errorf("%s: rules must be sorted by id", name)
		}
		byID := map[string]cfnvalidate.RuleInfo{}
		for _, r := range rules {
			byID[r.ID] = r
		}
		for id, want := range expected {
			rule, ok := byID[id]
			if !ok {
				t.Errorf("%s: rule %s must be listed", name, id)
				continue
			}
			if rule.Origin != want.origin {
				t.Errorf("%s: %s origin = %s, want %s", name, id, rule.Origin, want.origin)
			}
			if rule.Description != want.description {
				t.Errorf("%s: %s description = %q, want %q", name, id, rule.Description, want.description)
			}
			if want.severity != "" && rule.Severity != want.severity {
				t.Errorf("%s: %s severity = %s, want %s", name, id, rule.Severity, want.severity)
			}
		}
		lists[name] = rules
	}

	celJSON, _ := json.Marshal(lists["cel"])
	regoJSON, _ := json.Marshal(lists["rego"])
	compositeJSON, _ := json.Marshal(lists["composite"])
	if string(celJSON) != string(regoJSON) {
		t.Error("CEL and Rego must list identical rules with custom + guard sources")
	}
	if string(celJSON) != string(compositeJSON) {
		t.Error("composite must list identical rules to the standalone engines with custom + guard sources")
	}
}

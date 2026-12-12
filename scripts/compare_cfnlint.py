#!/usr/bin/env python3
"""Compare cloudformation-validate diagnostics against cfn-lint expected results.

Builds the native Rust engine (cargo release), runs cfn-benchmark to generate
fresh per-template JSON reports, then compares against cfn-lint baselines and
writes a comprehensive markdown report.

Only runs native Rust benchmarks - WASM and Java bindings produce identical
diagnostics so they are not needed for cfn-lint parity comparison.
Use compare_benchmarks.py for cross-binding performance comparison.

Usage:
    python3 scripts/compare_cfnlint.py --cfn-lint-root /path/to/cfn-lint [--engine rego|cel|composite] [--skip-build]
    CFN_LINT_ROOT=/path/to/cfn-lint python3 scripts/compare_cfnlint.py [--engine rego|cel|composite] [--skip-build]

When no flags are provided, runs all engines × all formats (standard, full).
Reports are written to scripts/<engine>/report_<engine>_<format>.md.
"""

import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from audit_rule_categorization import compute_rule_origins, is_generic_extension_finding

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent
SRC_DIR = PROJECT_ROOT / "src"
REPORTS_ROOT = SRC_DIR / "cfn-validate" / "reports"
CANONICAL_TEMPLATES = SRC_DIR / "resources" / "templates"
TEMPLATE_SUFFIXES = (".yaml", ".yml", ".json")
ENGINE_NAME = "rego"
ENGINE_REPORTS = SRC_DIR / "cfn-validate" / "reports" / "rego" / "json_detailed"
CFN_LINT_ROOT = Path(os.environ["CFN_LINT_ROOT"]) if "CFN_LINT_ROOT" in os.environ else None
CFN_LINT_RESULTS = None
CFN_LINT_TEMPLATES = None
OUTPUT_PATH = None
SKIP_BUILD = False


ALL_ENGINES = ["rego", "cel", "composite"]
OUTPUT_FORMAT = "detailed"
ITERATIONS = 1
# Rules that are correct engine-only findings - cfn-lint does not implement them.
# These are NOT false positives; they are intentional engine-extra coverage.
# Computed from audit_rule_categorization.compute_rule_origins() at init time.
ENGINE_EXTRA_RULES = set()  # populated by init_rule_origins()

# Populated by init_rule_origins() from audit_rule_categorization
_CFNLINT_TO_ENGINE = {}
_ENGINE_TO_CFNLINT = {}
_RULE_ALIASES = {}
_IS_ENGINE_EXTRA_DIAGNOSTIC = None  # callable from audit_rule_categorization


def init_rule_origins():
    """Initialize rule classification from audit_rule_categorization (single source of truth)."""
    global ENGINE_EXTRA_RULES, _CFNLINT_TO_ENGINE, _ENGINE_TO_CFNLINT, _RULE_ALIASES
    global _IS_ENGINE_EXTRA_DIAGNOSTIC
    origins = compute_rule_origins(CFN_LINT_ROOT)
    ENGINE_EXTRA_RULES = origins.engine_extra
    _CFNLINT_TO_ENGINE = origins.cfnlint_to_engine
    _ENGINE_TO_CFNLINT = origins.engine_to_cfnlint
    _RULE_ALIASES = origins.rule_aliases
    _IS_ENGINE_EXTRA_DIAGNOSTIC = origins.is_engine_extra_diagnostic


def parse_args():
    global CFN_LINT_ROOT, CFN_LINT_RESULTS, CFN_LINT_TEMPLATES, SKIP_BUILD, ENGINE_NAME
    engine_set = False
    i = 1
    while i < len(sys.argv):
        if sys.argv[i] == "--cfn-lint-root" and i + 1 < len(sys.argv):
            CFN_LINT_ROOT = Path(sys.argv[i + 1])
            i += 2
        elif sys.argv[i] == "--engine" and i + 1 < len(sys.argv):
            ENGINE_NAME = sys.argv[i + 1]
            if ENGINE_NAME not in ALL_ENGINES:
                print(f"Unknown engine '{ENGINE_NAME}', must be one of {ALL_ENGINES}", file=sys.stderr)
                sys.exit(1)
            engine_set = True
            i += 2
        elif sys.argv[i] == "--skip-build":
            SKIP_BUILD = True
            i += 1
        else:
            i += 1

    configure_run(ENGINE_NAME, OUTPUT_FORMAT)

    if CFN_LINT_ROOT is None:
        print("error: --cfn-lint-root or CFN_LINT_ROOT env var is required", file=sys.stderr)
        sys.exit(2)
    if not CFN_LINT_ROOT.exists():
        print(f"error: cfn-lint root does not exist: {CFN_LINT_ROOT}", file=sys.stderr)
        sys.exit(2)
    CFN_LINT_RESULTS = CFN_LINT_ROOT / "test" / "fixtures" / "results"
    CFN_LINT_TEMPLATES = CFN_LINT_ROOT / "test" / "fixtures" / "templates"

    return engine_set


def configure_run(engine, fmt):
    """Set globals for a specific engine/format combination."""
    global ENGINE_NAME, ENGINE_REPORTS, OUTPUT_PATH, OUTPUT_FORMAT
    ENGINE_NAME = engine
    OUTPUT_FORMAT = fmt
    ENGINE_REPORTS = SRC_DIR / "cfn-validate" / "reports" / engine / f"json_{fmt}"
    OUTPUT_PATH = SCRIPT_DIR / "snapshots" / f"report_{engine}_{fmt}.md"


# ── Build & Run ──────────────────────────────────────────────────────────────

def clean_reports():
    """Remove the entire reports/ tree before a run.

    Report filenames are derived from template stems and format/engine names, so
    anything left from a prior run - orphaned per-template reports for renamed or
    removed fixtures, aggregate JSON for a format not regenerated this run, or a
    stale report_*.md - is silently compared against the reference's live results
    and corrupts the FP/FN/location tallies (and inflates the cel↔rego diff with
    ghost disagreements). Wiping the whole tree up front guarantees every artifact
    read downstream was produced by this run.
    """
    if REPORTS_ROOT.exists():
        shutil.rmtree(REPORTS_ROOT)
    print(f"Cleaned reports directory: {REPORTS_ROOT}")


def build():
    if SKIP_BUILD:
        print("Skipping build (--skip-build)", file=sys.stderr)
        return
    print("=== Building release binary ===")
    result = subprocess.run(
        ["cargo", "build", "--profile", "release"],
        cwd=str(SRC_DIR), capture_output=True, text=True,
    )
    if result.returncode != 0:
        print(f"Build failed:\n{result.stderr}", file=sys.stderr)
        sys.exit(1)
    print("Build succeeded.")


def _warn_if_benchmark_stale(bench_bin):
    """Warn when the cfn-benchmark binary predates the newest Rust source.

    With --skip-build the script reuses whatever cfn-benchmark exists. A common
    trap is rebuilding only `cfn-validate` (`cargo build -p cfn-validate --bin
    cfn-validate`), which leaves cfn-benchmark stale - the comparison then runs on
    old behavior while a freshly-built snapshot passes, producing phantom results.
    """
    bench_mtime = bench_bin.stat().st_mtime
    newest_src = 0.0
    newest_path = None
    for rs in SRC_DIR.rglob("*.rs"):
        if "target" in rs.parts:
            continue
        m = rs.stat().st_mtime
        if m > newest_src:
            newest_src, newest_path = m, rs
    for rego in SRC_DIR.rglob("*.rego"):
        if "target" in rego.parts:
            continue
        m = rego.stat().st_mtime
        if m > newest_src:
            newest_src, newest_path = m, rego
    if newest_src > bench_mtime:
        print(
            f"WARNING: cfn-benchmark is older than {newest_path} - it may be stale. "
            f"Run `cargo build --release` (whole workspace) or drop --skip-build.",
            file=sys.stderr,
        )


def run_bench():
    bench_bin = SRC_DIR / "target" / "release" / "cfn-benchmark"
    if not bench_bin.exists():
        print(f"cfn-benchmark binary not found at {bench_bin}", file=sys.stderr)
        sys.exit(1)
    if SKIP_BUILD:
        _warn_if_benchmark_stale(bench_bin)

    cmd = [str(bench_bin), str(CANONICAL_TEMPLATES), "--engine", ENGINE_NAME, "--format", OUTPUT_FORMAT, "--iterations", str(ITERATIONS)]
    print(f"=== Running cfn-benchmark (engine={ENGINE_NAME}, format={OUTPUT_FORMAT}) ===")
    result = subprocess.run(cmd, cwd=str(SRC_DIR), capture_output=True, text=True)
    sys.stderr.write(result.stderr)
    if result.returncode != 0:
        print(f"cfn-benchmark failed (exit {result.returncode}):\n{result.stderr}", file=sys.stderr)
        sys.exit(1)


# ── Load cfn-lint expected results ───────────────────────────────────────────

def normalize_cfnlint_diags(diags):
    # cfn-lint metadata validation rules are out of scope for this engine
    EXCLUDED_RULES = {"W4001", "W4005"}
    out = []
    for d in diags:
        rule = d.get("Rule", {})
        if rule.get("Id", "") in EXCLUDED_RULES:
            continue
        loc = d.get("Location", {})
        path_parts = loc.get("Path") or []
        start = loc.get("Start", {})
        end = loc.get("End", {})
        resource_id = ""
        prop_path = ""
        if len(path_parts) >= 2 and path_parts[0] == "Resources":
            resource_id = str(path_parts[1])
            if len(path_parts) >= 3 and path_parts[2] == "Properties":
                prop_parts = [str(part) for part in path_parts[3:]]
                prop_path = "Properties." + ".".join(prop_parts) if prop_parts else "Properties"
            elif len(path_parts) >= 3:
                prop_path = ".".join(str(part) for part in path_parts[2:])
        cfnlint_id = rule.get("Id", "")
        cfnlint_sev = d.get("Level", "")
        engine_id = cfnlint_rule_to_engine(cfnlint_id)
        engine_sev = cfnlint_severity_to_engine(cfnlint_sev, cfnlint_id)
        out.append({
            "rule_id": engine_id,
            "cfnlint_rule_id": cfnlint_id,
            "rule_description": rule.get("ShortDescription", ""),
            "rule_source": rule.get("Source", ""),
            "severity": engine_sev,
            "message": d.get("Message", ""),
            "resource_id": resource_id,
            "resource_path": prop_path,
            "json_path": ".".join(str(p) for p in path_parts) if path_parts else "",
            "line": start.get("LineNumber", 0),
            "end_line": end.get("LineNumber", 0),
        })
    remaining_pattern_findings = Counter(
        (
            diagnostic["resource_id"],
            diagnostic.get("resource_path", "") or diagnostic.get("json_path", ""),
        )
        for diagnostic in out
        if diagnostic.get("cfnlint_rule_id") == "E3031"
    )
    remaining_condition_structure_findings = Counter(
        (
            diagnostic["resource_id"],
            diagnostic.get("resource_path", "") or diagnostic.get("json_path", ""),
        )
        for diagnostic in out
        if diagnostic.get("cfnlint_rule_id") in {"E8001", "E8003", "E8004", "E8005", "E8006"}
    )
    normalized_diagnostics = []
    for diagnostic in out:
        target = (
            diagnostic["resource_id"],
            diagnostic.get("resource_path", "") or diagnostic.get("json_path", ""),
        )
        if diagnostic.get("cfnlint_rule_id") == "E1155" and remaining_pattern_findings[target] > 0:
            remaining_pattern_findings[target] -= 1
            continue
        if diagnostic.get("cfnlint_rule_id") == "E1001" and remaining_condition_structure_findings[target] > 0:
            remaining_condition_structure_findings[target] -= 1
            continue
        normalized_diagnostics.append(diagnostic)
    return normalized_diagnostics


def _load_cfnlint_result_file(f, prefix, results, source_templates):
    """Load a single cfn-lint result JSON file into results dict.

    `source_templates` collects, per key, every template path the loaded results
    claim to have been produced from (None when a result names no template), so
    the pairing check can prove the compared bytes are identical.
    """
    if f.name.startswith("__"):
        return
    try:
        data = json.loads(f.read_text())
    except (json.JSONDecodeError, UnicodeDecodeError):
        return
    if not isinstance(data, list):
        return

    # The default key comes from the result filename, whose stem now embeds the
    # source extension as a suffix (template "metdata.yaml" -> result
    # "metadata_yaml.json")
    # Prefer the template filename read from the JSON's `Filename` field: the
    # result filename's base may differ from the real template name (e.g. result
    # "metadata_yaml.json" for template "metdata.yaml"), and the engine report is
    # keyed off the true template path.
    key = f"{prefix}_{f.stem}" if prefix else f.stem
    if data and isinstance(data[0], dict) and data[0].get("Filename"):
        tpl = data[0]["Filename"].replace("test/fixtures/templates/", "")
        # A legacy-named result (e.g. good/transform_serverless_template.json)
        # can describe a template whose freshly generated mirrored result
        # (<dir>/<stem>_<ext>.json) also exists; the two share a key, so the
        # legacy file must not shadow the fresh snapshot.
        template = Path(tpl)
        mirrored = CFN_LINT_RESULTS / template.with_name(f"{template.stem}_{template.suffix.lstrip('.')}.json")
        if f != mirrored and mirrored.exists():
            return
        derived = tpl.replace("/", "_").replace(".yaml", "_yaml").replace(".yml", "_yml").replace(".json", "_json")
        if derived:
            key = derived
        keyed_sources = [(key, CFN_LINT_TEMPLATES / tpl)]
    else:
        # An empty result list (cfn-lint found nothing) carries no `Filename`, so
        # the true template extension cannot be read from the diagnostics. Confirm
        # it instead by locating the mirror template under the templates tree; if
        # none exists the default key (from the result filename) is kept as-is.
        keyed_sources = _derive_key_from_template_path(f) or [(key, None)]
    diagnostics = normalize_cfnlint_diags(data)
    # Every diagnostic names its own template; a result whose diagnostics name
    # another template, or none, must not pass the pairing check on the strength
    # of the one that keyed it. Likewise a result that could belong to several
    # templates is recorded under every candidate key with every candidate, so no
    # candidate pair proves.
    named_templates = {source for _, source in keyed_sources}
    for diag in data:
        named = diag.get("Filename")
        named_templates.add(CFN_LINT_TEMPLATES / named.replace("test/fixtures/templates/", "") if named else None)
    for key, _ in keyed_sources:
        results[key] = diagnostics
        source_templates[key].update(named_templates)


def _derive_key_from_template_path(result_file):
    """Recover the extension-suffixed key for an empty-result file by locating the
    mirror template under CFN_LINT_TEMPLATES. The result stem now embeds the source
    extension as a suffix (e.g. "foo_yaml.json"), so split that suffix back off, find
    the matching template, and rebuild the key from its real extension. Returns the
    (key, template path) pair for every matching template, or an empty list if none
    exists (leaving the caller's default key in place)."""
    relative = result_file.relative_to(CFN_LINT_RESULTS)
    stem = relative.stem  # drops ".json"; still carries the "_yaml"/"_yml"/"_json" suffix
    keyed_sources = []
    for ext in ("yaml", "yml", "json"):
        base = stem[: -(len(ext) + 1)] if stem.endswith(f"_{ext}") else stem
        template = relative.with_name(f"{base}.{ext}")
        if (CFN_LINT_TEMPLATES / template).exists():
            key_path = str(template.with_suffix("")).replace(os.sep, "_")
            keyed_sources.append((f"{key_path}_{ext}", CFN_LINT_TEMPLATES / template))
    return keyed_sources


def load_cfnlint_results_from_files(source_templates):
    results = {}
    for f in sorted(CFN_LINT_RESULTS.glob("*.json")):
        _load_cfnlint_result_file(f, "", results, source_templates)
    for subdir in ["bad", "cdk", "good", "gh-issues", "integration", "issues", "lsp", "public", "quickstart"]:
        d = CFN_LINT_RESULTS / subdir
        if not d.exists():
            continue
        # Recurse to every depth. The per-file key is derived from the result's
        # internal `Filename` field, so arbitrarily nested fixtures (e.g.
        # good/resources/properties/*.json) still key correctly; the path-derived
        # prefix is only a fallback for files lacking a Filename. A shallow scan
        # would silently drop deeply-nested fixtures, hiding any engine finding on
        # those templates from the false-positive tally.
        for f in sorted(d.rglob("*.json")):
            if any(part.startswith("__") for part in f.relative_to(d).parts):
                continue
            rel_parents = "_".join(f.relative_to(d).parent.parts)
            prefix = f"{subdir}_{rel_parents}" if rel_parents else subdir
            _load_cfnlint_result_file(f, prefix, results, source_templates)
    return results


def load_cfnlint_inline_results(source_templates):
    results = {}
    py_file = CFN_LINT_ROOT / "test" / "integration" / "test_good_templates.py"
    if not py_file.exists():
        return results
    text = py_file.read_text()
    match = re.search(r'scenarios\s*=\s*\[', text)
    if not match:
        return results
    bracket_count, end = 0, match.start()
    for i in range(match.end() - 1, len(text)):
        if text[i] == '[': bracket_count += 1
        elif text[i] == ']':
            bracket_count -= 1
            if bracket_count == 0:
                end = i + 1
                break
    scenarios_text = re.sub(r'str\(\s*Path\(\s*("[^"]+")\s*\)\s*\)', r'\1',
                            text[match.start():end])
    try:
        local_ns = {"Path": str}
        exec(scenarios_text, {"Path": str, "__builtins__": {"str": str, "Path": str}}, local_ns)
        for scenario in local_ns.get("scenarios", []):
            filename = scenario.get("filename", "")
            rel = filename.replace("test/fixtures/templates/", "")
            key = rel.replace("/", "_").replace(".yaml", "_yaml").replace(".yml", "_yml").replace(".json", "_json")
            results[key] = normalize_cfnlint_diags(scenario.get("results", []))
            source_templates[key].add(CFN_LINT_TEMPLATES / rel)
    except Exception:
        pass
    return results


# ── Severity / rule-ID translation ───────────────────────────────────────────
# _CFNLINT_TO_ENGINE, _ENGINE_TO_CFNLINT, and _RULE_ALIASES are populated
# by init_rule_origins() from audit_rule_categorization.py (single source of truth).

_CFNLINT_SEV_MAP = {"warning": "Warning", "informational": "Info"}
_ENGINE_SEV_MAP = {"WARN": "Warning", "ERROR": "Error", "FATAL": "Fatal", "INFO": "Info", "DEBUG": "Debug"}


def _diag_sort_key(d):
    """Deterministic sort key for a diagnostic dict.

    Orders by (rule_id, resource_id, resource_path/json_path, line, end_line,
    message) so that comparison and output are independent of input order.
    """
    return (
        d.get("rule_id", ""),
        d.get("resource_id", ""),
        d.get("resource_path", "") or d.get("json_path", ""),
        d.get("line", 0),
        d.get("end_line", 0),
        d.get("message", ""),
    )



_NON_RESOURCE_SECTIONS = (
    "Outputs",
    "Conditions",
    "Mappings",
    "Parameters",
    "Rules",
    "Metadata",
    "Transform",
    "Globals",
)


def _normalize_engine_identity(resource_id, resource_path):
    """Normalize section paths to cfn-lint's dotted, resource-free identity."""
    if resource_id:
        return resource_id, resource_path
    for section in _NON_RESOURCE_SECTIONS:
        if resource_path == section or resource_path.startswith((f"{section}/", f"{section}.")):
            return "", resource_path.replace("/", ".")
    return resource_id, resource_path


def _cfnlint_fired_original_rule(diagnostics, rule_id):
    return any(diagnostic.get("cfnlint_rule_id") == rule_id for diagnostic in diagnostics)


def cfnlint_rule_to_engine(rule_id):
    """Translate a cfn-lint rule ID to the engine's canonical ID."""
    return _CFNLINT_TO_ENGINE.get(rule_id, rule_id)


def cfnlint_severity_to_engine(cfnlint_severity, rule_id):
    """Translate cfn-lint severity to engine severity."""
    engine_id = cfnlint_rule_to_engine(rule_id)
    if engine_id.startswith("F"):
        return "Fatal"
    if cfnlint_severity.lower() == "error":
        return "Error"
    return _CFNLINT_SEV_MAP.get(cfnlint_severity.lower(), cfnlint_severity)


# ── Load engine results ──────────────────────────────────────────────────────

def load_engine_results():
    results = {}
    for f in sorted(ENGINE_REPORTS.glob("*.json")):
        if f.name.startswith(".") or f.name.startswith("__"):
            continue
        try:
            data = json.loads(f.read_text())
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        key = f.stem
        diags = []
        for d in data.get("diagnostics", []):
            rule_id = d.get("ruleId", "")
            severity = d.get("severity", "")
            severity = _ENGINE_SEV_MAP.get(severity, severity)
            entity = d.get("entity") or {}
            resource_id = entity.get("logicalId", "") if entity.get("entityType") == "Resource" else ""
            resource_type = entity.get("resourceType", "")
            resource_path = d.get("propertyPath", "")
            if rule_id == "F0000":
                # cfn-lint's E0000 parse-error records never carry a Path, so the
                # engine's richer identity would defeat matching.
                resource_id = ""
                resource_path = ""
            else:
                resource_id, resource_path = _normalize_engine_identity(resource_id, resource_path)
            diags.append({
                "rule_id": rule_id,
                "rule_description": d.get("ruleDescription", ""),
                "rule_source": d.get("documentationUrl", ""),
                "severity": severity,
                "message": d.get("message", ""),
                "resource_id": resource_id,
                "resource_type": resource_type,
                "resource_path": resource_path,
                "line": d.get("startLine", 0),
                "end_line": d.get("endLine", 0),
                "category": d.get("category", ""),
                "phase": d.get("phase", ""),
            })
        results[key] = diags
    return results


# ── Comparison ───────────────────────────────────────────────────────────────


# _RULE_ALIASES is populated by init_rule_origins() from audit_rule_categorization.py


def _match_key(d):
    """Build match key: (rule_id, resource_id, resource_path) when path available,
    else (rule_id, resource_id, ''). More precise than resource-only matching.

    SAM transform errors (E0001) are a special case: cfn-lint anchors them at
    the template root (no resource_id, no path) while the engine extracts the
    offending resource and property path for accurate IDE navigation. Both
    tools emit byte-identical messages, so collapsing E0001 on the message
    gives a stable cross-tool match without sacrificing engine precision.
    """
    rule_id = d["rule_id"]
    if rule_id == "E0001":
        msg = d.get("message", "")
        if msg.startswith("Error transforming template:"):
            return (rule_id, "", msg)
    return (rule_id, d["resource_id"], _match_path(d))


def _match_path(d):
    return d.get("resource_path", "") or d.get("json_path", "")


def _paths_diverge(exp, act):
    """True when both diagnostics name a property path and the paths differ."""
    exp_path = _match_path(exp)
    act_path = _match_path(act)
    return bool(exp_path) and bool(act_path) and exp_path != act_path


def _alias_keys(key):
    """Return the alias keys for a match key in deterministic order."""
    rule_id, resource_id, path = key
    return [(alias, resource_id, path) for alias in sorted(_RULE_ALIASES.get(rule_id, set()))]


def _consume_match_buckets(expected_diagnostics, actual_buckets, candidate_keys):
    matched_pairs = []
    remaining_expected = expected_diagnostics
    for candidate_key in candidate_keys:
        if not remaining_expected:
            break
        actual_diagnostics = actual_buckets.get(candidate_key, [])
        pair_count = min(len(remaining_expected), len(actual_diagnostics))
        matched_pairs.extend(zip(remaining_expected[:pair_count], actual_diagnostics[:pair_count]))
        remaining_expected = remaining_expected[pair_count:]
        if pair_count:
            actual_buckets[candidate_key] = actual_diagnostics[pair_count:]
    return matched_pairs, remaining_expected


def _is_engine_extra(d):
    """Check if a diagnostic is a known engine-extra finding (not a false positive).

    Rule-ID-based checks use ENGINE_EXTRA_RULES from audit_rule_categorization.
    Message-based checks use the centralized predicate from the same module.
    """
    if d["rule_id"] in ENGINE_EXTRA_RULES:
        return True
    if _IS_ENGINE_EXTRA_DIAGNOSTIC and _IS_ENGINE_EXTRA_DIAGNOSTIC(d):
        return True
    return False


def _location_diverges(exp, act):
    """True when a matched pair reports the SAME finding on the SAME property at
    a different start line - a genuine per-property anchoring bug.

    Scoped deliberately to same-property pairs (equal, non-empty resource_id and
    resource_path). Structural / transform findings (E0001, E1001, W3005, …) that
    the reference anchors at the template or resource root while the engine
    anchors more precisely at the offending node carry no property path; those
    are an intentional precision improvement, not a data-source divergence, so
    they are excluded rather than flooding the report."""
    exp_line = exp.get("line", 0)
    act_line = act.get("line", 0)
    if not exp_line or not act_line or exp_line == act_line:
        return False
    exp_rid = exp.get("resource_id", "")
    act_rid = act.get("resource_id", "")
    if not exp_rid or exp_rid != act_rid:
        return False
    exp_path = exp.get("resource_path", "")
    act_path = act.get("resource_path", "")
    return bool(exp_path) and exp_path == act_path


def compare_template(cfnlint_diags, engine_diags):
    """Return (matched, unmatched_engine, false_negatives, generic_extension,
    path_divergent).

    Match by (rule_id, resource_id, path), then fall back to (rule_id,
    resource_id). Each phase consumes every exact rule-ID match before aliases,
    and alias matching consumes all available buckets as multisets. Remaining
    diagnostics receive the SAM generated-resource matching pass.

    A (rule_id, resource_id) fallback pair stays in matched, but when both
    sides name different property paths it is also returned in path_divergent:
    the finding fired on the resource yet possibly on another property.

    Generic extension findings never enter matching. They report a cfn-lint
    concern under a generic rule ID, so pairing one with a cfn-lint finding -
    even one translated to the same ID - would credit the concern to a rule
    that does not own it; the concern stays a false negative until its own
    rule or an explicit alias reports it.
    """
    generic_extension = [diagnostic for diagnostic in engine_diags if is_generic_extension_finding(diagnostic)]
    engine_diags = [diagnostic for diagnostic in engine_diags if not is_generic_extension_finding(diagnostic)]

    expected_full = defaultdict(list)
    for diagnostic in cfnlint_diags:
        expected_full[_match_key(diagnostic)].append(diagnostic)
    actual_full = defaultdict(list)
    for diagnostic in engine_diags:
        actual_full[_match_key(diagnostic)].append(diagnostic)

    matched = []
    pending_expected_full = []

    for key in sorted(expected_full):
        exact_matches, unmatched_expected = _consume_match_buckets(expected_full[key], actual_full, [key])
        matched.extend(exact_matches)
        pending_expected_full.append((key, unmatched_expected))

    remaining_expected = []
    for key, expected_diagnostics in pending_expected_full:
        alias_matches, unmatched_expected = _consume_match_buckets(
            expected_diagnostics,
            actual_full,
            _alias_keys(key),
        )
        matched.extend(alias_matches)
        remaining_expected.extend(unmatched_expected)

    remaining_actual = sorted(
        (diagnostic for actual_diagnostics in actual_full.values() for diagnostic in actual_diagnostics),
        key=_diag_sort_key,
    )

    expected_by_rule_resource = defaultdict(list)
    for diagnostic in remaining_expected:
        expected_by_rule_resource[(diagnostic["rule_id"], diagnostic["resource_id"])].append(diagnostic)
    actual_by_rule_resource = defaultdict(list)
    for diagnostic in remaining_actual:
        actual_by_rule_resource[(diagnostic["rule_id"], diagnostic["resource_id"])].append(diagnostic)

    resource_fallback_matches = []
    pending_expected_rule_resource = []
    for key in sorted(expected_by_rule_resource):
        exact_matches, unmatched_expected = _consume_match_buckets(
            expected_by_rule_resource[key],
            actual_by_rule_resource,
            [key],
        )
        resource_fallback_matches.extend(exact_matches)
        pending_expected_rule_resource.append((key, unmatched_expected))

    false_negatives = []
    for key, expected_diagnostics in pending_expected_rule_resource:
        rule_id, resource_id = key
        alias_keys = [
            (alias, resource_id)
            for alias in sorted(_RULE_ALIASES.get(rule_id, set()))
        ]
        alias_matches, unmatched_expected = _consume_match_buckets(
            expected_diagnostics,
            actual_by_rule_resource,
            alias_keys,
        )
        resource_fallback_matches.extend(alias_matches)
        false_negatives.extend(unmatched_expected)
    matched.extend(resource_fallback_matches)
    path_divergent = [(exp, act) for exp, act in resource_fallback_matches if _paths_diverge(exp, act)]

    remaining_actual = sorted(
        (
            diagnostic
            for actual_diagnostics in actual_by_rule_resource.values()
            for diagnostic in actual_diagnostics
        ),
        key=_diag_sort_key,
    )

    # Pass 3: cfn-lint's SAM transform renames generated resources with a
    # 10-hex-digit hash suffix (`Layer` -> `Layer7f955f606e`); the engine keeps
    # the template's logical ID. Pair remaining same-rule findings that differ
    # only by that suffix.
    def _sam_id_match(exp_id, act_id):
        if not exp_id or not act_id or exp_id == act_id:
            return False
        long_id, short_id = (exp_id, act_id) if len(exp_id) > len(act_id) else (act_id, exp_id)
        suffix = long_id[len(short_id):]
        return (long_id.startswith(short_id) and len(suffix) == 10
                and all(c in "0123456789abcdef" for c in suffix))

    def _strip_hash_suffix(message):
        return re.sub(r"\[(\w+?)[0-9a-f]{10}\]", r"[\1]", message)

    def _sam_renamed_match(expected_diagnostic, actual_diagnostic):
        if actual_diagnostic["rule_id"] != expected_diagnostic["rule_id"]:
            return False
        if _sam_id_match(
            expected_diagnostic.get("resource_id", ""),
            actual_diagnostic.get("resource_id", ""),
        ):
            return True
        # Transform errors carry the resource ID only in the message.
        return (
            expected_diagnostic["rule_id"] == "E0001"
            and _strip_hash_suffix(expected_diagnostic.get("message", ""))
            == _strip_hash_suffix(actual_diagnostic.get("message", ""))
        )

    unmatched_after_sam = []
    for expected_diagnostic in false_negatives:
        partner_index = next(
            (
                index
                for index, actual_diagnostic in enumerate(remaining_actual)
                if _sam_renamed_match(expected_diagnostic, actual_diagnostic)
            ),
            None,
        )
        if partner_index is None:
            unmatched_after_sam.append(expected_diagnostic)
            continue
        matched.append((expected_diagnostic, remaining_actual.pop(partner_index)))

    return matched, remaining_actual, unmatched_after_sam, generic_extension, path_divergent


# ── Report ───────────────────────────────────────────────────────────────────

def fmt_diag(d, template):
    """Format a single diagnostic as a rich markdown list item."""
    parts = [f"**{d['rule_id']}**"]
    # Show cfn-lint rule ID if it differs (Schema-origin rules: F→E)
    cfnlint_id = d.get("cfnlint_rule_id", "")
    if cfnlint_id and cfnlint_id != d["rule_id"]:
        parts.append(f"(cfn-lint: {cfnlint_id})")
    if d.get("resource_id"):
        parts.append(f"`{d['resource_id']}`")
    if d.get("resource_type"):
        parts.append(f"({d['resource_type']})")
    if d.get("resource_path"):
        parts.append(f"→ `{d['resource_path']}`")
    elif d.get("json_path"):
        parts.append(f"→ `{d['json_path']}`")
    if d.get("line"):
        loc = f"L{d['line']}"
        if d.get("end_line") and d["end_line"] != d["line"]:
            loc += f"-{d['end_line']}"
        parts.append(loc)
    parts.append(f"in `{template}`")
    msg = d["message"][:200].rstrip()
    return f"- {' '.join(parts)}\n  > {msg}"


def compute_template_coverage(cfnlint_all, engine_all):
    """Partition template keys into matched, cfnlint-only, and engine-only sets.

    Returns (matched_keys, cfnlint_only, engine_only). Unmatched sets are inputs
    that cannot be compared because no counterpart exists; they are excluded from
    parity scoring and reported in the markdown output.
    """
    matched_keys = sorted(set(cfnlint_all) & set(engine_all))
    cfnlint_only = sorted(set(cfnlint_all) - set(engine_all))
    engine_only = sorted(set(engine_all) - set(cfnlint_all))
    return matched_keys, cfnlint_only, engine_only


def _canonical_templates_by_key():
    """Index every canonical template by the report key cfn-benchmark derives from
    its relative path. The derivation is lossy (directory separators and the
    extension both become underscores), so one key can map to several templates."""
    by_key = defaultdict(list)
    for template in sorted(CANONICAL_TEMPLATES.rglob("*")):
        if not template.is_file() or template.suffix not in TEMPLATE_SUFFIXES:
            continue
        relative = template.relative_to(CANONICAL_TEMPLATES).as_posix()
        key = f"{relative[: -len(template.suffix)]}_{template.suffix[1:]}".replace("/", "_")
        by_key[key].append(template)
    return by_key


def verify_template_pairing(matched_keys, cfnlint_source_templates):
    """Prove every matched key compares reports produced from identical template bytes.

    A cfn-lint snapshot is comparable with the engine report of the same key only
    when the template cfn-lint ran on is byte-for-byte the canonical template the
    engine ran on; otherwise every FP/FN/location tally is wrong. Returns one line
    per pair that is not, or cannot be proven, identical, naming both sides. A key
    that several canonical templates derive fails whether or not it is matched,
    because cfn-benchmark keeps only one report for it.
    """
    canonical_by_key = _canonical_templates_by_key()
    matched = set(matched_keys)
    failures = []
    for key in sorted(set(canonical_by_key) | matched):
        canonicals = canonical_by_key.get(key, [])
        if len(canonicals) != 1:
            named = ", ".join(str(p) for p in canonicals) or "none"
            failures.append(f"{key}: key maps to {len(canonicals)} canonical templates: {named}")
            continue
        if key not in matched:
            continue
        canonical = canonicals[0]
        sources = cfnlint_source_templates[key]
        if None in sources:
            failures.append(f"{key}: a cfn-lint result records no template file name; canonical {canonical}")
            continue
        if len(sources) != 1:
            named = ", ".join(sorted(str(p) for p in sources))
            failures.append(f"{key}: cfn-lint results name {len(sources)} different templates: {named}; canonical {canonical}")
            continue
        source = next(iter(sources))
        if not source.is_file():
            failures.append(f"{key}: cfn-lint-side template missing: {source}; canonical {canonical}")
            continue
        if (not source.is_relative_to(CFN_LINT_TEMPLATES)
                or source.relative_to(CFN_LINT_TEMPLATES) != canonical.relative_to(CANONICAL_TEMPLATES)):
            failures.append(f"{key}: cfn-lint result names {source}, which does not mirror canonical {canonical}")
            continue
        if source.read_bytes() != canonical.read_bytes():
            failures.append(f"{key}: template bytes differ: {canonical} vs {source}")
    return failures


def run_single():
    cfnlint_source_templates = defaultdict(set)
    cfnlint_all = {
        **load_cfnlint_inline_results(cfnlint_source_templates),
        **load_cfnlint_results_from_files(cfnlint_source_templates),
    }
    engine_all = load_engine_results()

    # Sort diagnostics within each template for deterministic comparison/output
    for key in cfnlint_all:
        cfnlint_all[key] = sorted(cfnlint_all[key], key=_diag_sort_key)
    for key in engine_all:
        engine_all[key] = sorted(engine_all[key], key=_diag_sort_key)

    matched_keys, cfnlint_only, engine_only = compute_template_coverage(cfnlint_all, engine_all)

    pairing_failures = verify_template_pairing(matched_keys, cfnlint_source_templates)
    if pairing_failures:
        print(f"error: {len(pairing_failures)} template pairing failure(s) listed below; "
              f"{len(matched_keys)} matched pair(s) checked; no report written", file=sys.stderr)
        for failure in pairing_failures:
            print(f"  {failure}", file=sys.stderr)
        sys.exit(1)

    # Aggregate per-template comparison
    total_tp = total_fp = total_fn = total_ee = total_gx = 0
    perfect_templates = 0
    # per-template: key -> {"tp": int, "fp": [...], "ee": [...], "gx": [...], "fn": [...]}
    tpl_stats = {}
    # rule_id -> { "severity", "description", "source_url",
    #              "tp": [...], "fp": [...], "ee": [...], "gx": [...], "fn": [...] }
    rules = defaultdict(lambda: {"severity": "", "description": "", "source_url": "",
                                  "tp": [], "fp": [], "ee": [], "gx": [], "fn": []})

    # Matched-pair divergence the (rule_id, resource_id, path) key cannot see:
    # a pair whose start line differs is a wrong-location divergence - the
    # diagnostic fired but not where it should. Severity and message are NOT
    # compared: the engine deliberately re-severities some split rules and is
    # free to word diagnostics differently, so neither is a defect.
    location_mismatches = []  # (key, exp, act)
    path_divergent_matches = []  # (key, exp, act)

    for key in matched_keys:
        m, fp_all, fn, gx, path_divergent = compare_template(cfnlint_all[key], engine_all[key])
        path_divergent_matches.extend((key, exp, act) for exp, act in path_divergent)
        # If cfn-lint reported a parse error (F0000/E0000), it stopped further
        # validation. Engine findings beyond what cfn-lint reports are engine-extra.
        cfnlint_has_parse_error = any(
            d.get("rule_id") == "F0000" for d in cfnlint_all[key]
        )
        # E1028: the engine reports every undefined Fn::If condition; cfn-lint
        # short-circuits nested chains and skips branches under parent schema
        # failures. Unmatched engine E1028 is engine-extra only when cfn-lint
        # fired E1028 on this template or quotes the same condition; else FP.
        cfnlint_fired_e1028 = _cfnlint_fired_original_rule(cfnlint_all[key], "E1028")

        def _cfnlint_saw_condition(engine_diag):
            m = re.search(r"Fn::If condition '([^']+)'", engine_diag.get("message", ""))
            if not m:
                return False
            name = m.group(1)
            return any(
                "Fn::If" in d.get("message", "") and name in d.get("message", "")
                for d in cfnlint_all[key]
            )

        def _extra(d):
            if _is_engine_extra(d) or cfnlint_has_parse_error:
                return True
            if d.get("rule_id") != "E1028":
                return False
            return cfnlint_fired_e1028 or _cfnlint_saw_condition(d)

        fp = [d for d in fp_all if not _extra(d)]
        ee = [d for d in fp_all if _extra(d)]
        total_tp += len(m)
        total_fp += len(fp)
        total_ee += len(ee)
        total_gx += len(gx)
        total_fn += len(fn)
        if not fp and not gx and not fn:
            perfect_templates += 1
        tpl_stats[key] = {
            "tp": len(m),
            "fp": [(d["rule_id"], d) for d in fp],
            "ee": [(d["rule_id"], d) for d in ee],
            "gx": [(d["rule_id"], d) for d in gx],
            "fn": [(d["rule_id"], d) for d in fn],
        }
        for exp, act in m:
            rid = exp["rule_id"]
            rules[rid]["tp"].append((key, exp, act))
            rules[rid]["severity"] = rules[rid]["severity"] or exp["severity"]
            rules[rid]["description"] = rules[rid]["description"] or exp.get("rule_description", "")
            rules[rid]["source_url"] = rules[rid]["source_url"] or exp.get("rule_source", "")
            # A matched pair still diverges if the engine reports it at a
            # different line even though the (rule_id, resource_id, path) key
            # lined up.
            if _location_diverges(exp, act):
                location_mismatches.append((key, exp, act))
        for d in fp:
            rid = d["rule_id"]
            rules[rid]["fp"].append((key, d))
            rules[rid]["severity"] = rules[rid]["severity"] or d["severity"]
        for d in ee:
            rid = d["rule_id"]
            rules[rid]["ee"].append((key, d))
            rules[rid]["severity"] = rules[rid]["severity"] or d["severity"]
        for d in gx:
            rid = d["rule_id"]
            rules[rid]["gx"].append((key, d))
            rules[rid]["severity"] = rules[rid]["severity"] or d["severity"]
        for d in fn:
            rid = d["rule_id"]
            rules[rid]["fn"].append((key, d))
            rules[rid]["severity"] = rules[rid]["severity"] or d["severity"]
            rules[rid]["description"] = rules[rid]["description"] or d.get("rule_description", "")
            rules[rid]["source_url"] = rules[rid]["source_url"] or d.get("rule_source", "")

    total_fp_equivalent = total_fp + total_gx
    precision = total_tp / (total_tp + total_fp_equivalent) * 100 if (total_tp + total_fp_equivalent) else 0
    recall = total_tp / (total_tp + total_fn) * 100 if (total_tp + total_fn) else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0

    lines = []
    w = lines.append

    # ── Header ───────────────────────────────────────────────────────────
    w("# cloudformation-validate vs cfn-lint - Parity Report")
    w("")
    w(f"> Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    w(f"> Engine: **{ENGINE_NAME}**")
    w(f"> Detail level: **{OUTPUT_FORMAT}**")
    w("> Matching: exact rule IDs before aliases at `(rule_id, resource_id, path)`, then `(rule_id, resource_id)`, with SAM fallback")
    w(f"> Templates compared: **{len(matched_keys)}**")
    w(f"> Template pairs verified byte-identical (canonical vs cfn-lint-side): **{len(matched_keys)}**")
    w("")

    # ── Glossary ─────────────────────────────────────────────────────────
    w("## Terminology")
    w("")
    w("| Term | Meaning |")
    w("|------|---------|")
    w("| **TP** (True Positive) | Engine and cfn-lint agree - correct finding |")
    w("| **FP** (False Positive) | Engine reports it, cfn-lint doesn't - noise or engine bug |")
    w("| **EE** (Engine Extra) | Correct engine finding that cfn-lint does not cover |")
    w("| **GX** (Generic Extension) | Finding the generic extension path reports for a cfn-lint concern under a generic ID - never matched, never coverage, counted as a false positive in precision and mismatches |")
    w("| **FN** (False Negative) | cfn-lint expects it, engine misses it - gap in coverage |")
    w("| **Precision** | TP/(TP+FP+GX) - excludes Engine Extra from noise count |")
    w("| **Recall** | TP/(TP+FN) - how much of what cfn-lint expects the engine catches |")
    w("| **F1** | Harmonic mean of Precision and Recall - single quality score |")
    w("")

    # ── Summary ──────────────────────────────────────────────────────────
    w("## Summary")
    w("")
    w("| Metric | Value |")
    w("|--------|------:|")
    w(f"| True Positives | {total_tp} |")
    w(f"| False Positives (engine bugs) | {total_fp} |")
    w(f"| Engine Extra (correct, cfn-lint gap) | {total_ee} |")
    w(f"| Generic Extension (no canonical owner) | {total_gx} |")
    w(f"| False Negatives (engine misses) | {total_fn} |")
    w(f"| Precision | {precision:.2f}% |")
    w(f"| Recall | {recall:.2f}% |")
    w(f"| F1 | {f1:.2f}% |")
    w(f"| Unique rules detected | {len(rules)} |")
    w(f"| Perfect templates | {perfect_templates}/{len(matched_keys)} |")
    w(f"| Location mismatches (matched pairs) | {len(location_mismatches)} |")
    w(f"| Path-divergent fallback matches (counted as TP) | {len(path_divergent_matches)} |")
    w("")

    # ── Per-severity summary ─────────────────────────────────────────────
    sev_stats = defaultdict(lambda: [0, 0, 0, 0, 0])  # tp, fp, fn, ee, gx
    for rid, r in rules.items():
        sev = r["severity"] or "Unknown"
        sev_stats[sev][0] += len(r["tp"])
        sev_stats[sev][1] += len(r["fp"])
        sev_stats[sev][2] += len(r["fn"])
        sev_stats[sev][3] += len(r["ee"])
        sev_stats[sev][4] += len(r["gx"])

    w("### By Severity")
    w("")
    w("| Severity | TP | FP | EE | GX | FN | Precision | Recall |")
    w("|----------|---:|---:|---:|---:|---:|----------:|-------:|")
    for sev in ["Fatal", "Error", "Warning", "Info"]:
        tp, fp_s, fn_s, ee_s, gx_s = sev_stats.get(sev, [0, 0, 0, 0, 0])
        p = tp / (tp + fp_s + gx_s) * 100 if (tp + fp_s + gx_s) else 0
        rc = tp / (tp + fn_s) * 100 if (tp + fn_s) else 0
        w(f"| {sev} | {tp} | {fp_s} | {ee_s} | {gx_s} | {fn_s} | {p:.2f}% | {rc:.2f}% |")
    w("")

    # ── False Negatives (grouped by rule) ────────────────────────────────
    fn_rules = {rid: r for rid, r in rules.items() if r["fn"]}
    w(f"## False Negatives - {total_fn} missed findings across {len(fn_rules)} rules")
    w("")
    w("These are diagnostics cfn-lint expects but the engine does not report.")
    w("")

    for rid in sorted(fn_rules, key=lambda r: (-len(fn_rules[r]["fn"]), r)):
        r = fn_rules[rid]
        header = f"### {rid} - {len(r['fn'])} missed"
        if r["description"]:
            header += f" - {r['description']}"
        w(header)
        w("")

        by_tpl = defaultdict(list)
        for tpl, d in r["fn"]:
            by_tpl[tpl].append(d)
        for tpl in sorted(by_tpl):
            for d in sorted(by_tpl[tpl], key=_diag_sort_key):
                w(fmt_diag(d, tpl))
        w("")

    # ── False Positives (grouped by rule) ────────────────────────────────
    fp_rules = {rid: r for rid, r in rules.items() if r["fp"]}
    w(f"## False Positives - {total_fp} extra findings across {len(fp_rules)} rules")
    w("")
    w("These are diagnostics the engine reports but cfn-lint does not expect (potential bugs).")
    w("")

    for rid in sorted(fp_rules, key=lambda r: (-len(fp_rules[r]["fp"]), r)):
        r = fp_rules[rid]
        header = f"### {rid} - {len(r['fp'])} extra"
        if r["description"]:
            header += f" - {r['description']}"
        w(header)
        w("")

        by_tpl = defaultdict(list)
        for tpl, d in r["fp"]:
            by_tpl[tpl].append(d)
        for tpl in sorted(by_tpl):
            for d in sorted(by_tpl[tpl], key=_diag_sort_key):
                w(fmt_diag(d, tpl))
        w("")

    # ── Engine Extra (grouped by rule) ───────────────────────────────────
    ee_rules = {rid: r for rid, r in rules.items() if r["ee"]}
    w(f"## Engine Extra - {total_ee} correct findings across {len(ee_rules)} rules")
    w("")
    w("These are correct diagnostics the engine reports that cfn-lint does not cover.")
    w("")

    for rid in sorted(ee_rules, key=lambda r: (-len(ee_rules[r]["ee"]), r)):
        r = ee_rules[rid]
        header = f"### {rid} - {len(r['ee'])} findings"
        if r["description"]:
            header += f" - {r['description']}"
        w(header)
        w("")

        by_tpl = defaultdict(list)
        for tpl, d in r["ee"]:
            by_tpl[tpl].append(d)
        for tpl in sorted(by_tpl):
            for d in sorted(by_tpl[tpl], key=_diag_sort_key):
                w(fmt_diag(d, tpl))
        w("")

    # ── Generic Extension (grouped by rule) ──────────────────────────────
    gx_rules = {rid: r for rid, r in rules.items() if r["gx"]}
    w(f"## Generic Extension - {total_gx} findings across {len(gx_rules)} rules")
    w("")
    w("These findings come from the schema validator's generic extension path, which")
    w("reports a cfn-lint concern under a generic rule ID when no rule owns it. They")
    w("are never coverage: the concern they render stays a false negative until its")
    w("own rule or an explicit alias reports it. Each one counts as a false positive")
    w("in precision, per-template mismatches and perfect-template status.")
    w("")

    for rid in sorted(gx_rules, key=lambda r: (-len(gx_rules[r]["gx"]), r)):
        r = gx_rules[rid]
        w(f"### {rid} - {len(r['gx'])} findings")
        w("")

        by_tpl = defaultdict(list)
        for tpl, d in r["gx"]:
            by_tpl[tpl].append(d)
        for tpl in sorted(by_tpl):
            for d in sorted(by_tpl[tpl], key=_diag_sort_key):
                w(fmt_diag(d, tpl))
        w("")

    # ── Per-Template Breakdown ───────────────────────────────────────────
    imperfect = [(k, s) for k, s in tpl_stats.items() if s["fp"] or s["gx"] or s["fn"]]
    imperfect.sort(key=lambda x: (-(len(x[1]["fp"]) + len(x[1]["gx"]) + len(x[1]["fn"])), x[0]))

    w(f"## Per-Template Breakdown - {len(imperfect)} templates with mismatches")
    w("")
    for key, s in imperfect:
        total_mis = len(s["fp"]) + len(s["gx"]) + len(s["fn"])
        w(f"### `{key}` - {total_mis} mismatches ({s['tp']} TP, {len(s['fp'])} FP, {len(s['ee'])} EE, {len(s['gx'])} GX, {len(s['fn'])} FN)")
        w("")
        if s["fn"]:
            fn_rules_t = defaultdict(int)
            for rid, _ in s["fn"]:
                fn_rules_t[rid] += 1
            w(f"- FN: {', '.join(f'`{r}` ×{n}' if n > 1 else f'`{r}`' for r, n in sorted(fn_rules_t.items(), key=lambda x: (-x[1], x[0])))}")
        if s["fp"]:
            fp_rules_t = defaultdict(int)
            for rid, _ in s["fp"]:
                fp_rules_t[rid] += 1
            w(f"- FP: {', '.join(f'`{r}` ×{n}' if n > 1 else f'`{r}`' for r, n in sorted(fp_rules_t.items(), key=lambda x: (-x[1], x[0])))}")
        if s["ee"]:
            ee_rules_t = defaultdict(int)
            for rid, _ in s["ee"]:
                ee_rules_t[rid] += 1
            w(f"- EE: {', '.join(f'`{r}` ×{n}' if n > 1 else f'`{r}`' for r, n in sorted(ee_rules_t.items(), key=lambda x: (-x[1], x[0])))}")
        if s["gx"]:
            gx_rules_t = defaultdict(int)
            for rid, _ in s["gx"]:
                gx_rules_t[rid] += 1
            w(f"- GX: {', '.join(f'`{r}` ×{n}' if n > 1 else f'`{r}`' for r, n in sorted(gx_rules_t.items(), key=lambda x: (-x[1], x[0])))}")
        w("")

    # ── Inputs Excluded from Parity Comparison ─────────────────────────────
    if cfnlint_only or engine_only:
        w("## Inputs Excluded from Parity Comparison")
        w("")
        w("These templates cannot be compared because no counterpart exists in the")
        w("other tool's output. They are excluded from precision/recall scoring.")
        w("")

    if cfnlint_only:
        total_cfnlint_only_diags = sum(len(cfnlint_all[k]) for k in cfnlint_only)
        w(f"### cfn-lint results with no engine report — {len(cfnlint_only)} templates, "
          f"{total_cfnlint_only_diags} diagnostics")
        w("")
        for k in cfnlint_only:
            w(f"- `{k}` ({len(cfnlint_all[k])} diagnostics)")
        w("")

    if engine_only:
        total_engine_only_diags = sum(len(engine_all[k]) for k in engine_only)
        w(f"### Engine reports with no cfn-lint result — {len(engine_only)} templates, "
          f"{total_engine_only_diags} diagnostics")
        w("")
        for k in engine_only:
            w(f"- `{k}` ({len(engine_all[k])} diagnostics)")
        w("")

    # ── Root-Cause Analysis ──────────────────────────────────────────────
    w("## Root-Cause Analysis")
    w("")

    # FN root causes: group by rule prefix/category
    fn_by_cause = defaultdict(lambda: {"count": 0, "rules": set()})
    for rid, r in rules.items():
        if not r["fn"]:
            continue
        n = len(r["fn"])
        if rid.startswith("E3012"):
            # Sub-classify by message pattern
            for _, d in r["fn"]:
                msg = d["message"]
                if "integer" in msg or "number" in msg:
                    fn_by_cause["Type coercion (string↔number)"]["count"] += 1
                    fn_by_cause["Type coercion (string↔number)"]["rules"].add(rid)
                elif "boolean" in msg:
                    fn_by_cause["Type coercion (string↔boolean)"]["count"] += 1
                    fn_by_cause["Type coercion (string↔boolean)"]["rules"].add(rid)
                else:
                    fn_by_cause["Other type mismatch"]["count"] += 1
                    fn_by_cause["Other type mismatch"]["rules"].add(rid)
        elif rid.startswith("E1"):
            fn_by_cause["Intrinsic function validation"]["count"] += n
            fn_by_cause["Intrinsic function validation"]["rules"].add(rid)
        elif rid.startswith("E3"):
            fn_by_cause["Resource property validation"]["count"] += n
            fn_by_cause["Resource property validation"]["rules"].add(rid)
        elif rid.startswith("W"):
            fn_by_cause["Warning-level checks"]["count"] += n
            fn_by_cause["Warning-level checks"]["rules"].add(rid)
        elif rid.startswith("I"):
            fn_by_cause["Informational checks"]["count"] += n
            fn_by_cause["Informational checks"]["rules"].add(rid)
        else:
            fn_by_cause["Other"]["count"] += n
            fn_by_cause["Other"]["rules"].add(rid)

    w("### False Negative Root Causes")
    w("")
    w("| Cause | Count | % of FN | Rules |")
    w("|-------|------:|--------:|-------|")
    for cause, info in sorted(fn_by_cause.items(), key=lambda x: (-x[1]["count"], x[0])):
        pct = info["count"] / total_fn * 100 if total_fn else 0
        rule_list = ", ".join(sorted(info["rules"]))
        w(f"| {cause} | {info['count']} | {pct:.2f}% | {rule_list} |")
    w("")

    # FP root causes
    fp_by_cause = defaultdict(lambda: {"count": 0, "rules": set()})
    for rid, r in rules.items():
        if not r["fp"]:
            continue
        n = len(r["fp"])
        if rid == "F0000":
            fp_by_cause["Parse/resolver warnings surfaced as diagnostics"]["count"] += n
            fp_by_cause["Parse/resolver warnings surfaced as diagnostics"]["rules"].add(rid)
        elif rid == "W9003":
            fp_by_cause["Type coercion warnings (W9003 - cfn-lint accepts silently)"]["count"] += n
            fp_by_cause["Type coercion warnings (W9003 - cfn-lint accepts silently)"]["rules"].add(rid)
        elif rid in ("I1022", "I3011"):
            fp_by_cause["Stricter than cfn-lint (informational)"]["count"] += n
            fp_by_cause["Stricter than cfn-lint (informational)"]["rules"].add(rid)
        elif rid.startswith("W"):
            fp_by_cause["Stricter than cfn-lint (warnings)"]["count"] += n
            fp_by_cause["Stricter than cfn-lint (warnings)"]["rules"].add(rid)
        elif rid.startswith("E3") or rid.startswith("E1"):
            fp_by_cause["Over-reporting property/intrinsic errors"]["count"] += n
            fp_by_cause["Over-reporting property/intrinsic errors"]["rules"].add(rid)
        elif rid.startswith("I"):
            fp_by_cause["Extra informational findings"]["count"] += n
            fp_by_cause["Extra informational findings"]["rules"].add(rid)
        else:
            fp_by_cause["Other"]["count"] += n
            fp_by_cause["Other"]["rules"].add(rid)

    w("### False Positive Root Causes")
    w("")
    w("| Cause | Count | % of FP | Rules |")
    w("|-------|------:|--------:|-------|")
    for cause, info in sorted(fp_by_cause.items(), key=lambda x: (-x[1]["count"], x[0])):
        pct = info["count"] / total_fp * 100 if total_fp else 0
        rule_list = ", ".join(sorted(info["rules"]))
        w(f"| {cause} | {info['count']} | {pct:.2f}% | {rule_list} |")
    w("")

    # ── Location Mismatches (matched pairs) ───────────────────────────────
    # Reported last: these pairs matched on (rule_id, resource_id, path) - the
    # two-pass key - yet disagree on line. The key alone counts them as clean true
    # positives; surface them so wrong-location divergences are not silently
    # accepted. Kept at the bottom because they are lower-severity than an FP/FN
    # (the finding fired, just at a different line) and tend to be voluminous.
    if location_mismatches:
        w(f"## Location Mismatches - {len(location_mismatches)} matched pairs disagree on line")
        w("")
        w("Same rule ID + resource + path, but the engine start line differs from")
        w("the reference. (Messages are not compared - wording may differ freely.)")
        w("")
        w("Known benign class: on transformed (SAM) templates cfn-lint anchors")
        w("findings at the resource's first line because the")
        w("transform loses property line fidelity; the engine anchors at the")
        w("actual property line - deliberately more precise, not a defect.")
        w("")
        for key, exp, act in sorted(location_mismatches, key=lambda x: (
            x[1]["rule_id"], x[0],
            x[1].get("resource_id", ""), x[1].get("resource_path", ""),
            x[1].get("line", 0), x[2].get("line", 0),
            x[1].get("message", ""),
        )):
            w(f"- **{exp['rule_id']}** `{exp.get('resource_id','')}` → "
              f"`{exp.get('resource_path','')}` in `{key}`: "
              f"reference L{exp.get('line','?')} vs engine L{act.get('line','?')}")
        w("")

    # The (rule_id, resource_id) fallback credits these as TP; listing them
    # keeps a finding that moved to another property on the same resource from
    # passing silently as a match.
    if path_divergent_matches:
        w(f"## Path-Divergent Fallback Matches - {len(path_divergent_matches)} pairs matched on resource only")
        w("")
        w("Same rule (or alias) and resource, but the engine and the reference name")
        w("different property paths. They count as TP; review each for a finding")
        w("that fired on the wrong property.")
        w("")
        for key, exp, act in sorted(path_divergent_matches, key=lambda x: (
            x[1]["rule_id"], x[0], x[1].get("resource_id", ""),
            _match_path(x[1]), _match_path(x[2]), x[2]["rule_id"],
            x[1].get("line", 0), x[2].get("line", 0),
        )):
            engine_rule = "" if act["rule_id"] == exp["rule_id"] else f" (engine {act['rule_id']})"
            w(f"- **{exp['rule_id']}**{engine_rule} `{exp.get('resource_id','')}` in `{key}`: "
              f"reference `{_match_path(exp)}` L{exp.get('line','?')} vs "
              f"engine `{_match_path(act)}` L{act.get('line','?')}")
        w("")

    # ── Write ────────────────────────────────────────────────────────────
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text("\n".join(lines) + "\n")
    print(f"\nReport written to {OUTPUT_PATH} ({len(lines)} lines)")
    print(f"  Precision: {precision:.2f}%  Recall: {recall:.2f}%  F1: {f1:.2f}%")
    print(f"  TP={total_tp}  FP={total_fp}  EE={total_ee}  GX={total_gx}  FN={total_fn}")
    print(f"  LocationMismatch={len(location_mismatches)}  PathDivergentFallback={len(path_divergent_matches)}")
    print(f"  Template pairs verified byte-identical: {len(matched_keys)}")
    print(f"  Unmatched: {len(cfnlint_only)} cfn-lint-only, {len(engine_only)} engine-only (excluded from comparison)")


def main():
    engine_set = parse_args()
    init_rule_origins()
    clean_reports()
    build()
    engines = [ENGINE_NAME] if engine_set else ALL_ENGINES
    for engine in engines:
        configure_run(engine, "detailed")
        print(f"\n{'='*60}")
        print(f"  Engine: {engine}")
        print(f"{'='*60}")
        run_bench()
        run_single()


if __name__ == "__main__":
    main()

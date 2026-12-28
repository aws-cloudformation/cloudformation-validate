"""Run the selected cfn-lint checkout on the project corpus with its snapshot flags."""

import hashlib
import json
import multiprocessing
import os
import shlex
import subprocess
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path


def fingerprint(root, paths):
    # Match cfn-benchmark's corpus fingerprint, including relative names.
    digest = hashlib.sha256()
    for path in sorted(paths, key=lambda p: p.relative_to(root).as_posix()):
        content = hashlib.sha256(path.read_bytes()).hexdigest()
        digest.update(f"{path.relative_to(root).as_posix()}\t{content}\n".encode())
    return digest.hexdigest()


def schema_fingerprint(schema_dir):
    providers = list(schema_dir.glob("providers/*.json"))
    resources = list(schema_dir.glob("resources/*.json"))
    resource_ids = {path.stem for path in resources}
    if not {"sam", "us-east-1"}.issubset(path.stem for path in providers):
        raise ValueError(f"Missing SAM or us-east-1 provider map in {schema_dir}")
    for provider in providers:
        references = json.loads(provider.read_bytes())
        if not isinstance(references, dict) or not references:
            raise ValueError(f"Invalid provider map: {provider}")
        missing = set(references.values()) - resource_ids
        if missing:
            raise ValueError(f"{provider} references missing resource schemas: {sorted(missing)}")
    return fingerprint(schema_dir, [schema_dir / "version.json", *providers, *resources])


def checkout_identity(checkout):
    package = checkout / "src/cfnlint"
    paths = [p for p in package.rglob("*") if p.is_file() and "__pycache__" not in p.parts
             and p.suffix not in {".pyc", ".pyo"}]
    paths.append(checkout / "scripts/update_snapshot_results.sh")
    commit = subprocess.check_output(["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True).strip()
    return commit, fingerprint(checkout, paths)


def checkout_snapshot_flags(checkout):
    variants = []
    script = checkout / "scripts/update_snapshot_results.sh"
    for line in script.read_text().splitlines():
        if line.startswith("run_lint "):
            _, template, result, *flags = shlex.split(line, comments=True)
            if not template.startswith("$TEMPLATES_DIR/") or not result.startswith("$RESULTS_DIR/"):
                raise ValueError(f"Unrecognized snapshot entry in {script}: {line}")
            variants.append((Path(result), template.removeprefix("$TEMPLATES_DIR/"), flags))
    if not variants:
        raise ValueError(f"No cfn-lint snapshot entries in {script}")
    # Cached mode reads result files in path order. For templates with two
    # strictness variants, the last result supplies the comparison.
    return {template: flags for _, template, flags in sorted(variants)}


def select_checkout(checkout):
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(checkout / "src"))
    import cfnlint
    from cfnlint.schema import PROVIDER_SCHEMA_MANAGER
    from cfnlint.version import __version__

    if Path(cfnlint.__file__).resolve().parent != checkout / "src/cfnlint":
        raise RuntimeError(f"Imported {cfnlint.__file__} instead of {checkout}/src/cfnlint")
    schema_dir = Path(PROVIDER_SCHEMA_MANAGER._providers_dir).resolve().parent
    # A missing index makes cfn-lint automatically download into the user's cache.
    if not (schema_dir / "providers/us-east-1.json").is_file() or not any((schema_dir / "resources").glob("*.json")):
        raise ValueError(f"No installed provider schemas at {schema_dir}. Prepare a cache with cfn-lint --update-specs.")
    return __version__, schema_dir


def configure_worker(checkout):
    os.environ["AWS_REGION"] = "us-east-1"
    os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
    select_checkout(checkout)


def lint_template(job):
    from cfnlint.config import ConfigMixIn
    from cfnlint.runner.cli import Runner

    path, flags = job
    config = ConfigMixIn([str(path), "-e", "-c", "I", "--format", "json", "--config-file", os.devnull, *flags])
    runner = Runner(config)
    matches = sorted(runner.run(), key=lambda m: (m.filename, m.linenumber, m.rule.id))
    return json.loads(runner.formatter.print_matches(matches, runner.rules, config))


def lint_project_corpus(checkout, corpus):
    checkout = checkout.resolve()
    commit, source_hash = checkout_identity(checkout)
    version, schema_dir = select_checkout(checkout)
    schema_date = json.loads((schema_dir / "version.json").read_bytes())["schema_date"]
    schema_hash = schema_fingerprint(schema_dir)
    flags = checkout_snapshot_flags(checkout)
    templates = sorted(
        (p for p in corpus.rglob("*") if p.is_file() and p.suffix in {".json", ".yaml", ".yml"}),
        key=lambda p: -p.stat().st_size,
    )
    if not templates:
        raise ValueError(f"No CloudFormation templates in {corpus}")
    corpus_hash = fingerprint(corpus, templates)
    jobs = [(p, flags.get(p.relative_to(corpus).as_posix(), [])) for p in templates]
    print(f"Running cfn-lint {version} on {len(jobs)} templates with provider schemas {schema_date}", flush=True)
    # Some conditional rules give different findings across Python hash seeds.
    # Spawn fresh interpreters so the seed takes effect before cfn-lint imports.
    reference_seed = "0"
    previous_seed = os.environ.get("PYTHONHASHSEED")
    os.environ["PYTHONHASHSEED"] = reference_seed
    try:
        with ProcessPoolExecutor(
            max_workers=min(4, os.cpu_count() or 1), mp_context=multiprocessing.get_context("spawn"),
            initializer=configure_worker, initargs=(checkout,),
        ) as workers:
            findings = dict(zip(templates, workers.map(lint_template, jobs)))
    finally:
        if previous_seed is None:
            del os.environ["PYTHONHASHSEED"]
        else:
            os.environ["PYTHONHASHSEED"] = previous_seed

    def verify_sources():
        if schema_fingerprint(schema_dir) != schema_hash:
            raise ValueError(f"Provider schema snapshot changed while cfn-lint was running: {schema_dir}")
        if checkout_identity(checkout) != (commit, source_hash):
            raise ValueError(f"cfn-lint checkout changed during comparison: {checkout}")

    verify_sources()
    provenance = [
        f"Fresh cfn-lint {version} at `{commit}` with experimental and informational rules "
        f"(default region us-east-1, PYTHONHASHSEED={reference_seed})",
        f"cfn-lint source and snapshot flags SHA-256 `{source_hash}`",
        f"cfn-lint provider schemas `{schema_date}` (snapshot SHA-256 `{schema_hash}`)",
        f"Project corpus SHA-256 `{corpus_hash}`",
    ]
    return findings, provenance, corpus_hash, verify_sources

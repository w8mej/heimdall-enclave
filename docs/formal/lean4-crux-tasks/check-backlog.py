#!/usr/bin/env python3
"""Read-only integrity checks for planned documentation, not Lean verification."""

import argparse
import hashlib
import json
import re
import shlex
import tomllib
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

if not __debug__:
    raise RuntimeError("Documentation integrity checks require assertions; do not use Python -O.")


def check(folder):
    root = folder.parents[2]
    catalog = json.loads((folder / "catalog.json").read_text())
    contracts = json.loads((folder / "contracts.json").read_text())
    schema = json.loads((folder / "closure-record.schema.json").read_text())
    tasks = {row["id"]: row for row in catalog["tasks"]}
    obligations = {row["id"]: row for row in contracts["tasks"]}
    assert len(tasks) == len(catalog["tasks"]) == 57
    assert len(obligations) == len(contracts["tasks"]) == 57
    assert tasks.keys() == obligations.keys()
    assert catalog["fully_closed_original_areas"] == 0
    assert [a["number"] for a in catalog["areas"]] == list(range(1, 21))
    assert sum(t["area"] is not None for t in tasks.values()) == 53
    assert all(t["status"] == "PLANNED" for t in tasks.values())
    assert all(a["status"] == "IN PROGRESS" for a in catalog["areas"])
    visited, active = set(), []

    def visit(name):
        assert name in tasks, name
        assert name not in active, "cycle: " + " -> ".join(active + [name])
        if name in visited:
            return
        active.append(name)
        deps = tasks[name]["depends_on"] + [
            row["id"] for row in tasks[name].get("conditional_dependencies", [])
        ]
        assert len(deps) == len(set(deps)), name
        for dep in deps:
            visit(dep)
        active.pop()
        visited.add(name)

    for name in tasks:
        visit(name)
    declarations, source_symbols, commands = [], 0, set()
    for name, task in tasks.items():
        record = obligations[name]
        assert task["kind"] == record["kind"]
        doc = (folder / task["specification"]).read_text()
        assert re.search(r"^## " + re.escape(name) + r":", doc, re.M), name
        assert f"### {name} acceptance contract" in doc, name
        assert "## Source-derived details and boundary cases" in doc
        assert "CONTRACT.md" in doc and "closure-record.schema.json" in doc
        for field in ("domain", "required_result", "positive_case",
                      "semantic_mutation_to_reject", "negative_cases",
                      "required_outputs", "required_review_passes"):
            assert record[field], (name, field)
        if record["kind"] == "proof":
            assert record["proposed_theorems"], name
        else:
            assert not record["proposed_theorems"], name
        declarations.extend(record["proposed_theorems"])
        for proposed in record["proposed_theorems"]:
            assert f"`{proposed}`" in doc, (name, proposed)
        for item in record["source_symbols"]:
            text = (root / item["path"]).read_text()
            assert re.search(r"\b" + re.escape(item["symbol"]) + r"\b", text), item
            source_symbols += 1
        commands.update(record["existing_regression_commands"])
        for command in record["existing_regression_commands"]:
            if "f66_literal_copy_must_not_drop_the_recorded_confidentiality" in command:
                assert "--ignored" not in shlex.split(command), "F66 is unignored on current main"
        if "after_repair_regression_command" in record:
            commands.add(record["after_repair_regression_command"])
    assert len(declarations) == len(set(declarations))
    anchors = 0
    for area in catalog["areas"]:
        assert set(area["slices"]) == {
            name for name, task in tasks.items() if task["area"] == area["number"]
        }
        for path in area["source_anchors"]:
            assert (root / path).is_file(), path
            anchors += 1
    manifests = list((root / "crates").glob("*/Cargo.toml"))
    manifests += list((root / "services").glob("*/Cargo.toml"))
    packages = {tomllib.loads(p.read_text())["package"]["name"]: p.parent
                for p in manifests}
    test_targets = set()
    for command in commands:
        argv = shlex.split(command)
        if argv[:2] == ["cargo", "test"]:
            assert "--locked" in argv
            package = argv[argv.index("-p") + 1]
            base = packages[package]
            if "--lib" in argv:
                assert (base / "src/lib.rs").is_file(), command
            for i, token in enumerate(argv):
                if token == "--test":
                    target = argv[i + 1]
                    assert (base / "tests" / (target + ".rs")).is_file(), command
                    test_targets.add((package, target))
        elif argv[0] == "python3":
            if argv[1] == "-m":
                assert argv[2] == "unittest", command
                assert (root / argv[argv.index("-s") + 1]).is_dir(), command
            else:
                assert (root / argv[1]).is_file(), command
        else:
            raise AssertionError("Unreviewed command: " + command)
    links, inline_paths = 0, 0
    docs = list(folder.glob("*.md"))
    docs += [root / "proofs/lean4/COVERAGE.md",
             root / "docs/formal/lean4-coverage-ticket.md"]
    for doc in docs:
        text = doc.read_text()
        assert text.endswith("\n"), doc
        assert all(line == line.rstrip() for line in text.splitlines()), doc
        for target in re.findall(r"\[[^\]]+\]\(([^)]+)\)", text):
            if "://" in target or target.startswith("#"):
                continue
            assert (doc.parent / target.split("#", 1)[0]).resolve().exists(), (doc, target)
            links += 1
        for candidate in re.findall(r"`([^`\n]+)`", text):
            if not candidate.startswith(("crates/", "services/", "proofs/", "scripts/", "tools/", "docs/")):
                continue
            variants = [candidate]
            while any("{" in path for path in variants):
                expanded = []
                for path in variants:
                    match = re.search(r"\{([^{}]+)\}", path)
                    if match:
                        expanded.extend(path[:match.start()] + word + path[match.end():]
                                        for word in match[1].split(","))
                    else:
                        expanded.append(path)
                variants = expanded
            for path in variants:
                assert (root / path).exists(), (doc, path)
                inline_paths += 1
    for value in walk(schema):
        if isinstance(value, dict) and "$ref" in value:
            ref = value["$ref"]
            assert ref.startswith("#/"), ref
            target = schema
            for part in ref[2:].split("/"):
                target = target[part.replace("~1", "/").replace("~0", "~")]
    transport = check_transport_mapping(root, folder)
    baseline = json.loads((folder / catalog["baseline"]).read_text())
    assert baseline["file_count"] == len(baseline["files_sha256"])
    for path, digest in baseline["files_sha256"].items():
        assert hashlib.sha256((root / path).read_bytes()).hexdigest() == digest, path
    return {
        "status": "PASS", "scope": "Documentation integrity only; no Lean/Rust/native execution or proof closure.",
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        "areas": 20, "slices": 57, "area_slices": 53,
        "kinds": dict(Counter(row["kind"] for row in tasks.values())),
        "proposed_not_implemented_declarations": len(declarations),
        "source_symbols": source_symbols, "source_anchors": anchors,
        "existing_commands_checked_statically": len(commands),
        "existing_cargo_integration_targets": len(test_targets),
        "markdown_links": links, "inline_paths": inline_paths,
        "current_baseline_hashes": len(baseline["files_sha256"]),
        "transport_mapping": transport,
        "checks": ["area/slice/kind completeness", "dependencies including conditional edges",
                   "dossier contracts and future declaration references", "source symbol locations",
                   "existing regression command targets", "links and whitespace",
                   "JSON schema local references", "current source snapshot hashes"],
    }


def check_transport_mapping(root, folder):
    """Detect stale reviewed references; this does not prove Rust refinement."""
    mapping = json.loads((folder / "transport-mapping.json").read_text())
    modules = ("TransportAdmission", "SnapshotBrokerProtocol", "NamespaceKeyringProtocol",
               "SwarmAuthorization", "TransportClosure", "TransportStartup")
    assert mapping["authority_revision"] == "c4a0f303497216305370779ca4a44375891c6e67"
    assert mapping["scope"] == "Static mapping integrity; no Rust refinement or production acceptance."
    assert [row["id"] for row in mapping["slices"]] == [f"LAT-{i:02}" for i in range(1, 7)]
    types = json.loads((root / "proofs/lean4/theorem-types.json").read_text())
    definitions = json.loads((root / "proofs/lean4/transport-contracts.json").read_text())
    for row, module in zip(mapping["slices"], modules):
        assert row["module"] == module
        assert set(row["profiles"]) == {"L1", "L2", "L3"}
        assert all(row["profiles"].values())
        assert row["status"] == "PARTIAL_MODEL_SOURCE_REFINEMENT_OPEN"
        assert row["remaining_gaps"] and row["model_scope"]
        for path in (f"Enclave/{module}.lean", f"Test/{module}Test.lean"):
            assert path in definitions, path
            assert hashlib.sha256((root / "proofs/lean4" / path).read_bytes()).hexdigest() == definitions[path], path
            namespace = path.removesuffix(".lean").replace("/", ".")
            import_file = "Test.lean" if path.startswith("Test/") else "Enclave.lean"
            assert re.search(r"^import " + re.escape(namespace) + r"\s*$",
                             (root / "proofs/lean4" / import_file).read_text(), re.M), namespace
        assert row["theorems"] and row["requirements"] and row["rust_sources"] and row["rust_tests"]
        for name in row["theorems"]:
            assert name.startswith(f"Enclave.{module}.") and name in types, name
            assert re.search(r"^theorem " + re.escape(name.rsplit(".", 1)[1]) + r"\b",
                             (root / f"proofs/lean4/Enclave/{module}.lean").read_text(), re.M), name
        for requirement in row["requirements"]:
            assert requirement["text"] in (root / requirement["path"]).read_text(), requirement
        for path in row["rust_sources"] + row["rust_tests"]:
            assert (root / path).is_file(), path
    assert mapping["bounded_exact_main"]["catalog_membership"] == "Separate implemented model slice; excluded from the 57 planned full-source slices."
    contract = (root / "docs/formal/lat05-exact-main-task-contract.md").read_text()
    for number in range(1, 7):
        assert f"SEL-{number:02}" in contract
    for name in ("selected_main_metadata_is_exact", "selected_same_root_has_coherent_metadata",
                 "visible_certificate_has_exact_main_metadata"):
        assert f"Enclave.TransportClosure.{name}" in types and name in contract, name
    assert "## L4G-10C: Bounded exact-main model repair" in (folder / "10-artifact-admission.md").read_text()
    guards = mapping["bounded_guard_increment"]
    assert guards["authority_revision"] == "0832c2f23cdff635c21220db2b85399cc56b831e"
    assert guards["scope"] == "Selected guard relations through trusted shallow translation; full source/caller/native refinement open."
    assert (root / guards["contract"]).is_file() and (root / guards["matrix"]).is_file()
    assert [row["id"] for row in guards["slices"]] == [f"SG-{i:02}" for i in range(1, 10)]
    for row in guards["slices"]:
        assert row["status"] == "BOUNDED_GUARD_PROVED_TRUSTED_TRANSLATION"
        assert row["theorems"] and all(name in types for name in row["theorems"])
    for path in ("Enclave/RustGuardSemantics.lean", "Enclave/TransportGuardSource.lean",
                 "Enclave/TransportGuardRefinement.lean", "Test/TransportGuardRefinementTest.lean"):
        assert hashlib.sha256((root / "proofs/lean4" / path).read_bytes()).hexdigest() == definitions[path], path
    return {"slices": 6, "profiles_per_slice": 3, "status": "PASS",
            "bounded_guard_slices": 9, "scope": mapping["scope"]}


def walk(value):
    yield value
    if isinstance(value, dict):
        for child in value.values():
            yield from walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from walk(child)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = check(Path(__file__).resolve().parent)
    rendered = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.write_text(rendered)
    print(rendered, end="")

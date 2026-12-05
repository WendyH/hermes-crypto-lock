#!/usr/bin/env python3
"""Validate the Hermes Crypto Lock spec graph and the OpenAPI contract.

Checks (no network, stdlib + PyYAML):
  * frontmatter parses; id/type/title/status present; ids unique;
  * parent / depends-on / implements point at known ids;
  * local markdown links resolve to files;
  * specs/openapi.yaml parses, is 3.1, has unique operationIds and resolvable $refs;
  * every operation declares responses;
  * error codes used by the OpenAPI enum match the protocol catalogue.

Exit code 0 = valid, 1 = issues found, 2 = tooling problem.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    print("validate_specs: PyYAML is required (pip install pyyaml)", file=sys.stderr)
    sys.exit(2)

ROOT = Path(__file__).resolve().parent.parent
SPEC_FILES = [
    ROOT / "docs" / "engineering" / "product.md",
    ROOT / "docs" / "engineering" / "architecture.md",
    *sorted((ROOT / "specs").glob("*.md")),
    *sorted((ROOT / "crates").glob("*/SPEC.md")),
]
OPENAPI = ROOT / "specs" / "openapi.yaml"
KNOWN_ERROR_CODES = {
    "invalid_request",
    "invalid_credentials",
    "client_disabled",
    "session_already_pending",
    "invalid_public_key",
    "session_not_found",
    "session_closed",
    "rate_limited",
    "approval_channel_unavailable",
    "internal_error",
    "lease_expired_or_revoked",
    "lease_ip_mismatch",
    "route_not_allowed",
    "model_not_in_catalog",
}

issues: list[str] = []


def fail(message: str) -> None:
    issues.append(message)


def parse_frontmatter(text: str):
    if not text.startswith("---\n"):
        return None, text
    end = text.find("\n---\n", 4)
    if end < 0:
        return None, text
    raw = text[4:end]
    try:
        meta = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        return exc, text
    return meta, text[end + 5 :]


def check_specs():
    ids: dict[str, Path] = {}
    parsed = []
    for path in SPEC_FILES:
        if not path.exists():
            fail(f"missing spec file: {path.relative_to(ROOT)}")
            continue
        text = path.read_text(encoding="utf-8")
        meta, body = parse_frontmatter(text)
        rel = path.relative_to(ROOT).as_posix()
        if meta is None:
            fail(f"{rel}: no frontmatter")
            continue
        if isinstance(meta, Exception):
            fail(f"{rel}: invalid frontmatter: {meta}")
            continue
        for key in ("id", "type", "title", "status"):
            if not meta.get(key):
                fail(f"{rel}: frontmatter is missing '{key}'")
        sid = meta.get("id")
        if sid:
            if sid in ids:
                fail(f"duplicate id '{sid}' in {rel} and {ids[sid].relative_to(ROOT)}")
            else:
                ids[sid] = path
        parsed.append((rel, meta, body))

    relations = ("parent", "depends-on", "implements")
    for rel, meta, _ in parsed:
        for key in relations:
            value = meta.get(key)
            if value is None:
                continue
            refs = value if isinstance(value, list) else [value]
            for ref in refs:
                if ref not in ids:
                    fail(f"{rel}: {key} references unknown id '{ref}'")

    # Local markdown links (skip anchors and absolute URLs).
    for rel, _meta, body in parsed:
        for target in re.findall(r"\]\(([^)]+)\)", body):
            target = target.split("#", 1)[0].strip()
            if not target or target.startswith(("http://", "https://", "mailto:")):
                continue
            candidate = (ROOT / rel).parent / target
            if not candidate.exists():
                fail(f"{rel}: link target does not exist: {target}")

    return ids


def resolve_pointer(doc, ref: str):
    if not ref.startswith("#/"):
        return None
    node = doc
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return None
    return node


def walk_refs(node, path="$"):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "$ref" and isinstance(value, str):
                yield path, value
            else:
                yield from walk_refs(value, f"{path}/{key}")
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from walk_refs(value, f"{path}/{index}")


def check_openapi():
    if not OPENAPI.exists():
        fail("specs/openapi.yaml is missing")
        return
    try:
        doc = yaml.safe_load(OPENAPI.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        fail(f"specs/openapi.yaml: invalid YAML: {exc}")
        return
    if not isinstance(doc, dict):
        fail("specs/openapi.yaml: root is not an object")
        return
    version = str(doc.get("openapi", ""))
    if not version.startswith("3.1"):
        fail(f"specs/openapi.yaml: expected OpenAPI 3.1, got '{version}'")

    paths = doc.get("paths")
    if not isinstance(paths, dict) or not paths:
        fail("specs/openapi.yaml: no paths")
        return

    seen_ops: dict[str, str] = {}
    for path, item in paths.items():
        if not isinstance(item, dict):
            fail(f"path {path}: not an object")
            continue
        for method, operation in item.items():
            if method.startswith("x-") or method == "parameters":
                continue
            if not isinstance(operation, dict):
                continue
            op_id = operation.get("operationId")
            if not op_id:
                fail(f"{method.upper()} {path}: missing operationId")
            elif op_id in seen_ops:
                fail(f"duplicate operationId '{op_id}' in {seen_ops[op_id]} and {path}")
            else:
                seen_ops[op_id] = path
            if not operation.get("responses"):
                fail(f"{method.upper()} {path}: no responses")

    for path, ref in walk_refs(doc):
        if resolve_pointer(doc, ref) is None:
            fail(f"unresolved $ref at {path}: {ref}")

    # Error code enum, when present, must be a subset of the protocol catalogue.
    schemas = doc.get("components", {}).get("schemas", {})
    for name, schema in schemas.items():
        props = schema.get("properties", {}) if isinstance(schema, dict) else {}
        code = props.get("code")
        if isinstance(code, dict) and isinstance(code.get("enum"), list):
            for value in code["enum"]:
                if value not in KNOWN_ERROR_CODES:
                    fail(f"schema {name}: error code '{value}' is not in the protocol catalogue")

    return len(paths), len(seen_ops), len(schemas)


def main() -> int:
    ids = check_specs()
    api = check_openapi()
    if issues:
        print(f"spec validation: {len(issues)} issue(s)")
        for issue in issues:
            print(f"  - {issue}")
        return 1
    paths, ops, schemas = api if api else (0, 0, 0)
    print(
        f"spec validation: ok — {len(ids)} specs, {paths} paths, {ops} operations, {schemas} schemas"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

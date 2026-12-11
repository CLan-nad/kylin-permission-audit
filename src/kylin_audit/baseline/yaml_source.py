from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
from typing import Any

import yaml


class YamlBaselineError(ValueError):
    """Raised when the YAML rule source is invalid."""


class _UniqueKeyLoader(yaml.SafeLoader):
    pass


def _construct_mapping(loader: yaml.SafeLoader, node: yaml.Node, deep: bool = False) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise YamlBaselineError("duplicate YAML key: %s" % key)
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping,
)


def _load_yaml_file(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise YamlBaselineError("cannot read %s: %s" % (path, exc)) from exc
    try:
        documents = list(yaml.load_all(text, Loader=_UniqueKeyLoader))
    except yaml.YAMLError as exc:
        raise YamlBaselineError("invalid YAML in %s: %s" % (path, exc)) from exc
    if len(documents) != 1:
        raise YamlBaselineError("%s must contain exactly one YAML document" % path)
    document = documents[0]
    if not isinstance(document, dict):
        raise YamlBaselineError("%s must contain a mapping" % path)
    return document


def _rule_path(rule: dict[str, Any]) -> PurePosixPath:
    checker = str(rule.get("checker") or "")
    reference = str(rule.get("reference") or "")
    rule_id = str(rule.get("id") or "")
    if not checker or not reference or not rule_id:
        raise YamlBaselineError("rule is missing checker, reference, or id")
    return PurePosixPath(checker) / reference / ("%s.yaml" % rule_id)


def _resolve_rule_path(rules_dir: Path, relative: str) -> Path:
    if not isinstance(relative, str) or not relative:
        raise YamlBaselineError("manifest entries must be non-empty strings")
    pure = PurePosixPath(relative)
    if pure.is_absolute() or ".." in pure.parts:
        raise YamlBaselineError("unsafe manifest path: %s" % relative)
    path = rules_dir.joinpath(*pure.parts)
    try:
        path.resolve().relative_to(rules_dir.resolve())
    except ValueError as exc:
        raise YamlBaselineError("manifest path escapes rules directory: %s" % relative) from exc
    return path


def load_yaml_rules(rules_dir: str | Path) -> dict[str, Any]:
    """Load the YAML rule tree into the existing JSON payload shape."""
    root = Path(rules_dir)
    metadata = _load_yaml_file(root / "baseline.yaml")
    manifest = _load_yaml_file(root / "manifest.yaml")
    if set(manifest) != {"rules", "content_rules"}:
        raise YamlBaselineError("manifest.yaml must contain rules and content_rules")

    payload = dict(metadata)
    seen_files: set[str] = set()
    fact_keys: set[tuple[str, str]] = set()
    content_ids: set[str] = set()

    for kind in ("rules", "content_rules"):
        entries = manifest[kind]
        if not isinstance(entries, list):
            raise YamlBaselineError("manifest.%s must be an array" % kind)
        loaded: list[dict[str, Any]] = []
        for entry in entries:
            if entry in seen_files:
                raise YamlBaselineError("duplicate manifest entry: %s" % entry)
            seen_files.add(entry)
            path = _resolve_rule_path(root, entry)
            rule = _load_yaml_file(path)
            expected = _rule_path(rule)
            if PurePosixPath(entry) != expected:
                raise YamlBaselineError(
                    "manifest path %s does not match %s" % (entry, expected)
                )
            if kind == "rules":
                if "check" in rule:
                    raise YamlBaselineError(
                        "%s: factual rule must not define check" % entry
                    )
                key = (str(rule.get("id") or ""), str(rule.get("reference") or ""))
                if key in fact_keys:
                    raise YamlBaselineError(
                        "duplicate factual rule id/reference: %s/%s" % key
                    )
                fact_keys.add(key)
            else:
                if "check" not in rule:
                    raise YamlBaselineError("%s: content rule must define check" % entry)
                rule_id = str(rule.get("id") or "")
                if rule_id in content_ids:
                    raise YamlBaselineError("duplicate content rule id: %s" % rule_id)
                content_ids.add(rule_id)
            loaded.append(rule)
        payload[kind] = loaded

    discovered = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*.yaml")
        if path.name not in {"baseline.yaml", "manifest.yaml"}
    }
    missing = sorted(discovered - seen_files)
    extra = sorted(seen_files - discovered)
    if missing:
        raise YamlBaselineError("YAML files missing from manifest: %s" % ", ".join(missing))
    if extra:
        raise YamlBaselineError("manifest entries do not exist: %s" % ", ".join(extra))
    return payload


def dump_baseline_json(payload: dict[str, Any]) -> bytes:
    """Serialize with the exact formatting used by the committed JSON."""
    return (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

"""Translation consistency: en mirrors strings.json; nl mirrors keys/placeholders."""

from __future__ import annotations

import json
from pathlib import Path
import re

_COMPONENT = Path(__file__).resolve().parents[1] / "custom_components" / "ha_firewall"
_PLACEHOLDER = re.compile(r"\{(\w+)\}")


def _load(name: str) -> dict:
    return json.loads((_COMPONENT / name).read_text(encoding="utf-8"))


def _paths(value: object, prefix: tuple[str, ...] = ()) -> dict[str, str]:
    """Flatten nested dicts to ``a.b.c`` key paths (leaves must be strings)."""
    flat: dict[str, str] = {}
    if isinstance(value, dict):
        for key, sub in value.items():
            flat.update(_paths(sub, (*prefix, str(key))))
    else:
        assert isinstance(value, str)
        flat[".".join(prefix)] = value
    return flat


def test_en_is_byte_identical_to_strings() -> None:
    """translations/en.json is a byte-for-byte copy of strings.json."""
    assert (_COMPONENT / "translations" / "en.json").read_bytes() == (
        _COMPONENT / "strings.json"
    ).read_bytes()


def test_nl_has_the_same_key_paths() -> None:
    """nl.json carries exactly the same string keys as strings.json."""
    assert set(_paths(_load("translations/nl.json"))) == set(_paths(_load("strings.json")))


def test_nl_has_the_same_placeholders_per_string() -> None:
    """Every string has the same {placeholder} tokens in English and Dutch."""
    en = _paths(_load("strings.json"))
    nl = _paths(_load("translations/nl.json"))
    for path, text in en.items():
        assert set(_PLACEHOLDER.findall(text)) == set(_PLACEHOLDER.findall(nl[path])), path


def test_manifest_has_no_cloud_dependency() -> None:
    """Setup must not wait for cloud: that only lengthens the startup window."""
    manifest = json.loads(
        (Path(__file__).parent.parent / "custom_components/ha_firewall/manifest.json")
        .read_text(encoding="utf-8")
    )
    assert "cloud" not in manifest.get("after_dependencies", [])
    assert "cloud" not in manifest.get("dependencies", [])

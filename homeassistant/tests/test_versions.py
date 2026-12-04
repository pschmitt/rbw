"""The integration ships with rbw, so it carries rbw's version."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

HOMEASSISTANT = Path(__file__).parents[1]
CARGO_TOML = HOMEASSISTANT.parent / "Cargo.toml"
MANIFEST = HOMEASSISTANT / "custom_components" / "rbw" / "manifest.json"
PYPROJECT = HOMEASSISTANT / "pyproject.toml"


def _version(text: str) -> str:
    match = re.search(r'^version = "(.*)"$', text, re.MULTILINE)
    assert match, "no version found"
    return match.group(1)


@unittest.skipUnless(CARGO_TOML.is_file(), "needs the rbw source tree")
class VersionTests(unittest.TestCase):
    # `just release-prepare` moves both (tools/release-hooks.sh); this fails
    # when they were changed by hand or the hook broke.
    def test_manifest_version_is_rbws(self) -> None:
        rbw = _version(CARGO_TOML.read_text())
        self.assertEqual(json.loads(MANIFEST.read_text())["version"], rbw)

    def test_pyproject_version_is_rbws(self) -> None:
        rbw = _version(CARGO_TOML.read_text())
        self.assertEqual(_version(PYPROJECT.read_text()), rbw)


if __name__ == "__main__":
    unittest.main()

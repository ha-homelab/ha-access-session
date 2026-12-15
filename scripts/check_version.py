"""Enforce the release toolkit's PEP 440 package version across both components."""

import json
import re
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import version_state


def valid_package_version(value):
    """Accept stable, beta, release candidate and nightly toolkit versions."""
    return re.fullmatch(r"\d+\.\d+\.\d+(?:(?:b|rc)\d+|\.dev\d+)?", value) is not None


def check(root):
    """Prove one authored number, or the single number a stamped build carries."""
    policy_path = root / ".release-policy.json"
    policy = json.loads(policy_path.read_text()) if policy_path.is_file() else {}
    if policy.get("version_state") and not (root / ".release-plan.json").is_file():
        version_state.check(root, policy)
        print("Version synchronized: " + version_state.read_authored(root, policy))
        return
    version = (root / "version").read_text().strip()
    assert valid_package_version(version), "Invalid release version"
    assert (
        json.loads((root / "custom_components/ha_access_session/manifest.json").read_text())[
            "version"
        ]
        == version
    )
    assert tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"] == version
    print("Version synchronized: " + version)


if __name__ == "__main__":
    check(Path(__file__).resolve().parents[1])

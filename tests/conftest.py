"""Shared pytest fixtures and path setup.

Every test runs against the *installed* engine code in this repository — no
network access, no real malicious URLs, and no live browser required.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Sample threat indicators live only in the test fixtures. Production lists in
# extension/data ship empty, so a fixture can never become a live block entry.
os.environ.setdefault("SECUREBROWSE_DATA_DIR", str(ROOT / "tests" / "fixtures" / "data"))

# Tests must never read a real downloaded threat dataset, or results would
# depend on whether this machine happened to refresh the feeds.
os.environ.setdefault("SECUREBROWSE_THREAT_DIR", str(ROOT / "tests" / "fixtures" / "threat"))


@pytest.fixture(scope="session")
def project_root() -> Path:
    return ROOT


@pytest.fixture()
def analyze():
    from python_engine.detector.engine import analyze_url

    return analyze_url

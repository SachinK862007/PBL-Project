"""Shared pytest fixtures and path setup.

Every test runs against the *installed* engine code in this repository — no
network access, no real malicious URLs, and no live browser required.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@pytest.fixture(scope="session")
def project_root() -> Path:
    return ROOT


@pytest.fixture()
def analyze():
    from python_engine.detector.engine import analyze_url

    return analyze_url

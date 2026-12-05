"""Every test gets its own empty audit log and a cold model-digest cache, so
no test writes into data/audit/ or depends on another test's state."""
import dataclasses

import pytest

from app import audit, llm


@pytest.fixture(autouse=True)
def isolated_audit(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "settings",
                        dataclasses.replace(audit.settings, audit_db=str(tmp_path / "audit.db")))
    llm._digests.clear()
    yield tmp_path / "audit.db"
    llm._digests.clear()

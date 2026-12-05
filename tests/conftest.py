import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend import crypto_engine as ce  # noqa: E402

FAST = 100_000  # minimum accepted iteration count; keeps the suite fast


@pytest.fixture
def pw():
    return ce.PasswordSecret("correct horse battery staple")


@pytest.fixture
def key():
    return ce.KeySecret(ce.generate_key())


@pytest.fixture
def client(tmp_path):
    from fastapi.testclient import TestClient
    from backend.api import create_app
    app = create_app(tmp_path / "data")
    app.state.settings.update({"pbkdf2_iterations": 210_000})
    c = TestClient(app, headers={"X-Cipher-Client": "1"})
    c.data_dir = tmp_path / "data"
    return c

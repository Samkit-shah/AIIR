import pytest

from aiir.config import Settings
from aiir.db import Store


@pytest.fixture
def store():
    return Store(":memory:")


@pytest.fixture
def settings():
    return Settings(db_path=":memory:", anthropic_model="claude-opus-5-5", public_url="http://localhost:8000",
                    admin_password=None, max_upload_mb=5)

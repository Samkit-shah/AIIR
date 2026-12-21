import pytest

from aiir.config import Settings
from aiir.db import Store


@pytest.fixture
def store():
    return Store(":memory:")


@pytest.fixture
def settings():
    # allow_no_auth: the test client calls itself "testserver", which is not a loopback name.
    return Settings(db_path=":memory:", max_upload_mb=5, allow_no_auth=True, analysis_delay_s=0)

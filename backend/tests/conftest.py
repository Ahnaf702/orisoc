import pytest


@pytest.fixture(autouse=True)
def _clean_environment(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Unit tests must not depend on the developer's shell."""
    if "integration" in str(request.path):
        return
    for name in ("SEED_DEMO_USERS", "DEMO_PASSWORD", "JWT_SECRET", "APP_ENV", "AI_PROVIDER"):
        monkeypatch.delenv(name, raising=False)

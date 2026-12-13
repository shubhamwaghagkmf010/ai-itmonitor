"""Test setup. The application reads its settings when it is imported, so the values the tests need
are set here first. They take priority over anything in a real backend/.env on the machine."""
import os

os.environ["SECRET_KEY"] = "t" * 48
os.environ["ENVIRONMENT"] = "development"


import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _confirmation_prompt_off_unless_a_test_turns_it_on(monkeypatch):
    """In the product, removing a machine or killing a process asks for the person's password. The many tests
    that only care about what those actions do should not each have to supply it; the tests of the prompt
    itself switch the setting on for real, through the settings API."""
    from backend.app.services import settings_store
    monkeypatch.setitem(settings_store.SPECS["confirm_dangerous"], "default", False)

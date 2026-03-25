from __future__ import annotations

import pytest


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--base-url",
        action="store",
        default=None,
        help="Base URL for live Streamable HTTP integration tests.",
    )


@pytest.fixture
def base_url(request: pytest.FixtureRequest) -> str:
    value = request.config.getoption("--base-url")
    if not value:
        pytest.skip("integration tests require --base-url")
    return value

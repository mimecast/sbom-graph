"""The listener's broker credentials name its own ACL user (docs/design/e4-s2-falkordb-acl-users.md).

The listener authenticates to FalkorDB's Redis as the broker-only
``sbom-listener`` user.  These tests cover the URL it builds and that the
password never reaches a log record once a username is in the URL.
"""

from __future__ import annotations

import logging
import secrets
from urllib.parse import unquote, urlsplit

import pytest

from sonatype_lifecycle_release_listener import celery_client


@pytest.fixture(autouse=True)
def _fresh_client():
    celery_client.clear_celery_client()
    yield
    celery_client.clear_celery_client()


def _set_creds(monkeypatch: pytest.MonkeyPatch, username: str, password: str) -> None:
    # The module reads the environment at import; patch the captured values.
    monkeypatch.setattr(celery_client, "_REDIS_USERNAME", username)
    monkeypatch.setattr(celery_client, "_REDIS_PASSWORD", password)
    monkeypatch.setattr(celery_client, "_REDIS_HOST", "fdb")
    monkeypatch.setattr(celery_client, "_REDIS_PORT", "6379")
    monkeypatch.setattr(celery_client, "_REDIS_SSL", False)


def test_url_carries_acl_username(monkeypatch: pytest.MonkeyPatch) -> None:
    password = secrets.token_urlsafe(24)
    _set_creds(monkeypatch, "sbom-listener", password)
    assert (
        celery_client._build_url("1") == f"redis://sbom-listener:{password}@fdb:6379/1"
    )


def test_no_username_keeps_default_user(monkeypatch: pytest.MonkeyPatch) -> None:
    password = secrets.token_urlsafe(24)
    _set_creds(monkeypatch, "", password)
    assert celery_client._build_url("2") == f"redis://:{password}@fdb:6379/2"


def test_no_password_means_no_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_creds(monkeypatch, "sbom-listener", "")
    assert celery_client._build_url("1") == "redis://fdb:6379/1"


def test_password_with_url_delimiters_is_encoded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    password = "a@b/c:d#" + secrets.token_urlsafe(8)
    _set_creds(monkeypatch, "sbom-listener", password)
    parts = urlsplit(celery_client._build_url("1"))
    assert parts.hostname == "fdb"
    assert unquote(parts.username or "") == "sbom-listener"
    assert unquote(parts.password or "") == password


def test_kombu_reads_username_and_password_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """kombu, which opens the connection, decodes what we encoded."""
    from kombu.utils.url import url_to_parts

    password = "p@ss/" + secrets.token_urlsafe(12)
    _set_creds(monkeypatch, "sbom-listener", password)
    parts = url_to_parts(celery_client._build_url("1"))
    assert parts.username == "sbom-listener"
    assert parts.password == password
    assert parts.hostname == "fdb"


def test_init_log_redacts_password_keeps_username(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    password = secrets.token_urlsafe(24)
    _set_creds(monkeypatch, "sbom-listener", password)
    with caplog.at_level(logging.INFO, logger=celery_client.__name__):
        celery_client.get_celery_client()
    assert password not in caplog.text
    # The username stays visible (which ACL user connected); the password is
    # masked by this module and again by the shared redaction layer.
    assert "redis://sbom-listener:" in caplog.text


@pytest.mark.parametrize("scheme", ["redis", "rediss"])
def test_filter_redacts_user_password_urls(scheme: str) -> None:
    password = secrets.token_urlsafe(24)
    url = f"{scheme}://sbom-listener:{password}@fdb:6379/1"
    record = logging.LogRecord(
        "kombu", logging.ERROR, "", 0, "broker %s down: %s", (url, url), None
    )
    celery_client._RedactSecretsFilter().filter(record)
    rendered = record.getMessage()
    assert password not in rendered
    assert f"{scheme}://sbom-listener:*****@fdb:6379/1" in rendered

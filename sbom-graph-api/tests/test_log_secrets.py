"""Secrets never reach the logs, and logs carry a request ID (AGENTS.md rule 10).

These tests force real failures with secret-bearing inputs and check the
captured log output, rather than inspecting individual logger calls: the
leaks this guards against come from library exception text that no call
site shows.
"""

from __future__ import annotations

import base64
import logging
from collections.abc import Iterator
from pathlib import Path

import pytest
from sbom_graph_model.log_redaction import install_redaction

from sbom_graph_api import logging_setup
from sbom_graph_api.config import DatabaseConfig
from sbom_graph_api.services.token_storage import TokenStorageError, TokenStorageService
from tests._auth_app import auth_app


def _fake_jwt(claims: str) -> str:
    """Build a JWT-shaped string at runtime; it is unsigned and not a credential.

    Built rather than written out so secret scanners do not flag the source.
    """

    def seg(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    return ".".join((seg(b'{"alg":"HS256"}'), seg(claims.encode()), seg(b"not-a-signature")))


# Shaped like an API token so the JWT pattern applies; not a real credential.
FAKE_TOKEN = _fake_jwt('{"sub":"alice","type":"api_token"}')


@pytest.fixture
def redaction() -> Iterator[None]:
    """Install redaction for one test, restoring the previous factory after."""
    previous = logging.getLogRecordFactory()
    install_redaction()
    try:
        yield
    finally:
        logging.setLogRecordFactory(previous)


def _storage(tmp_path: Path) -> TokenStorageService:
    return TokenStorageService(
        DatabaseConfig(path=str(tmp_path / "tokens.db"), encryption_key="k" * 32)
    )


class TestDatabaseErrorsDoNotLeak:
    """A failing INSERT must not log the token or its encrypted form."""

    def _fail_with_duplicate_jti(self, storage: TokenStorageService) -> None:
        storage.store_token("alice", FAKE_TOKEN, "first", jti="same-jti")
        with pytest.raises(TokenStorageError):
            storage.store_token("alice", FAKE_TOKEN + "x", "second", jti="same-jti")

    def test_engine_hides_bound_parameters(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        # Without the redaction factory: hide_parameters alone must keep the
        # INSERT's values (token hash, ciphertext) out of the error text.
        storage = _storage(tmp_path)
        with caplog.at_level(logging.DEBUG):
            self._fail_with_duplicate_jti(storage)
        assert "UNIQUE constraint failed" in caplog.text  # still diagnosable
        assert "gAAAAA" not in caplog.text  # Fernet ciphertext prefix
        assert storage._hash_token(FAKE_TOKEN + "x") not in caplog.text

    def test_with_redaction_installed(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture, redaction: None
    ) -> None:
        storage = _storage(tmp_path)
        with caplog.at_level(logging.DEBUG):
            self._fail_with_duplicate_jti(storage)
        assert FAKE_TOKEN not in caplog.text
        assert "gAAAAA" not in caplog.text


class TestConfigureLogging:
    """The API sets up its own handler when nothing else has (gunicorn)."""

    @pytest.fixture
    def bare_root(self) -> Iterator[logging.Logger]:
        """Simulate gunicorn: the root logger has no handlers at all.

        pytest attaches its capture handlers to the root logger at the start
        of each test phase, so they are stripped here, inside the call phase
        (fixtures run in the setup phase), and put back afterwards.
        """
        root = logging.getLogger()
        saved_handlers, saved_level = root.handlers[:], root.level
        previous_factory = logging.getLogRecordFactory()
        try:
            yield root
        finally:
            root.handlers[:] = [
                h for h in root.handlers if not getattr(h, logging_setup.HANDLER_MARKER, False)
            ]
            for handler in saved_handlers:
                if handler not in root.handlers:
                    root.addHandler(handler)
            root.setLevel(saved_level)
            logging.setLogRecordFactory(previous_factory)

    def test_info_records_are_written(
        self,
        bare_root: logging.Logger,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Before this fix, INFO records (including the audit trail) were
        # dropped under gunicorn: with no root handler, Python's last-resort
        # handler prints WARNING and above only.
        monkeypatch.delenv("LOG_LEVEL", raising=False)
        bare_root.handlers.clear()
        logging_setup.configure_logging()
        logging.getLogger("sbom_graph_api.audit").info("audit probe")
        assert "audit probe" in capsys.readouterr().err

    def test_output_is_redacted(
        self,
        bare_root: logging.Logger,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.delenv("LOG_LEVEL", raising=False)
        bare_root.handlers.clear()
        logging_setup.configure_logging()
        logging.getLogger("sbom_graph_api.test").info("Bearer %s", FAKE_TOKEN)
        err = capsys.readouterr().err
        assert FAKE_TOKEN not in err
        assert "[REDACTED" in err

    def test_log_level_from_environment(
        self, bare_root: logging.Logger, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("LOG_LEVEL", "warning")
        bare_root.handlers.clear()
        logging_setup.configure_logging()
        assert bare_root.level == logging.WARNING

    def test_invalid_log_level_falls_back_to_info(
        self, bare_root: logging.Logger, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("LOG_LEVEL", "chatty")
        bare_root.handlers.clear()
        logging_setup.configure_logging()
        assert bare_root.level == logging.INFO

    def test_handler_is_added_once(
        self, bare_root: logging.Logger, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("LOG_LEVEL", raising=False)
        bare_root.handlers.clear()
        logging_setup.configure_logging()
        logging_setup.configure_logging()
        ours = [h for h in bare_root.handlers if getattr(h, logging_setup.HANDLER_MARKER, False)]
        assert len(ours) == 1


class TestRequestId:
    """Every response carries a request ID that also appears in the logs."""

    def test_generated_when_absent(self, tmp_path: Path) -> None:
        with auth_app(tmp_path) as app, app.test_client() as client:
            response = client.get("/health")
        request_id = response.headers.get("X-Request-ID")
        assert request_id and len(request_id) == 32

    def test_valid_inbound_id_is_kept(self, tmp_path: Path) -> None:
        with auth_app(tmp_path) as app, app.test_client() as client:
            response = client.get("/health", headers={"X-Request-ID": "trace-abc.123_x"})
        assert response.headers["X-Request-ID"] == "trace-abc.123_x"

    @pytest.mark.parametrize(
        "inbound", ["short", "x" * 65, "id; level=ERROR forged", "a b c d e f g h"]
    )
    def test_invalid_inbound_id_is_replaced(self, tmp_path: Path, inbound: str) -> None:
        with auth_app(tmp_path) as app, app.test_client() as client:
            response = client.get("/health", headers={"X-Request-ID": inbound})
        assert response.headers["X-Request-ID"] != inbound
        assert len(response.headers["X-Request-ID"]) == 32

    def test_log_records_carry_the_id(self, tmp_path: Path) -> None:
        records: list[logging.LogRecord] = []

        class Capture(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                records.append(record)

        handler = Capture()
        handler.addFilter(logging_setup.RequestIdFilter())
        logger = logging.getLogger("sbom_graph_api.test_request_id")
        logger.addHandler(handler)
        try:
            with auth_app(tmp_path) as app, app.test_client() as client:

                @app.get("/_probe")
                def _probe() -> str:
                    logger.warning("inside request")
                    return "ok"

                response = client.get("/_probe", headers={"X-Request-ID": "probe-id-0001"})
        finally:
            logger.removeHandler(handler)
        assert response.status_code == 200
        assert records[0].request_id == "probe-id-0001"

    def test_unhandled_error_returns_static_message_and_id(self, tmp_path: Path) -> None:
        with auth_app(tmp_path) as app, app.test_client() as client:
            app.config["PROPAGATE_EXCEPTIONS"] = False

            @app.get("/_boom")
            def _boom() -> str:
                raise RuntimeError("password=hunter2 internal detail")

            response = client.get("/_boom", headers={"Accept": "application/json"})
        assert response.status_code == 500
        body = response.get_json()
        assert body["error"] == "Internal server error"
        assert body["request_id"] == response.headers["X-Request-ID"]
        assert "hunter2" not in response.get_data(as_text=True)


class TestEnginesHideParameters:
    """Both SQLite engines keep bound values out of exception text."""

    def test_token_engine(self, tmp_path: Path) -> None:
        assert _storage(tmp_path)._get_engine().hide_parameters is True

    def test_user_engine(self, tmp_path: Path) -> None:
        from sbom_graph_api.services.user_storage import UserStorageService

        storage = UserStorageService(
            DatabaseConfig(path=str(tmp_path / "users.db"), encryption_key="k" * 32)
        )
        assert storage._get_engine().hide_parameters is True


class TestSessionIdNeverLogged:
    """The login-session ``sid`` (threat model S7) is a bearer secret.

    A full sign-in, use, password change, admin disable, logout and a forced
    store failure run with every logger at DEBUG; no ``sid`` may appear in
    the captured output.  Its stored form is a hash (see also
    ``tests/test_session_revocation.py::TestStorage``).
    """

    def test_sid_absent_from_logs_at_every_level(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        import secrets
        from unittest.mock import patch

        from sbom_graph_api.services.token_storage import get_token_storage, hash_sid
        from sbom_graph_api.services.user_storage import get_user_storage

        origin = {"Origin": "http://localhost"}
        password = secrets.token_urlsafe(16)
        sids: list[str] = []
        with caplog.at_level(logging.DEBUG), auth_app(tmp_path) as app:
            users = get_user_storage()
            users.create_user("root", password=password, is_admin=True, must_change_password=False)
            users.create_user("alice", password=password, must_change_password=False)
            alice = app.test_client()
            alice.post("/auth/login", data={"username": "alice", "password": password})
            with alice.session_transaction() as sess:
                sids.append(sess["sid"])
            alice.get("/auth/tokens?format=json")
            alice.post("/auth/tokens/create", data={"token_name": "ci"})
            new_pw = secrets.token_urlsafe(16)
            alice.post(
                "/auth/change-password",
                data={
                    "current_password": password,
                    "new_password": new_pw,
                    "confirm_password": new_pw,
                },
            )
            with alice.session_transaction() as sess:
                sids.append(sess["sid"])
            with patch.object(
                get_token_storage(), "get_login_session", side_effect=RuntimeError("locked")
            ):
                alice.get("/auth/tokens?format=json")
            alice.post("/auth/login", data={"username": "alice", "password": new_pw})
            with alice.session_transaction() as sess:
                sids.append(sess["sid"])
            root = app.test_client()
            root.post("/auth/login", data={"username": "root", "password": password})
            with root.session_transaction() as sess:
                sids.append(sess["sid"])
            root.post(
                "/auth/admin/users/alice/toggle-active", headers={"Accept": "application/json"}
            )
            root.post("/auth/logout", headers=origin)
        assert len(set(sids)) == 4
        assert "Login-session check failed" in caplog.text  # the failure was logged
        for sid in sids:
            assert sid not in caplog.text
            assert hash_sid(sid) not in caplog.text

    def test_sid_key_is_redacted(self, caplog: pytest.LogCaptureFixture, redaction: None) -> None:
        import secrets

        sid = secrets.token_urlsafe(32)
        with caplog.at_level(logging.DEBUG):
            logging.getLogger("sbom_graph_api.test").debug("session sid=%s", sid)
            logging.getLogger("sbom_graph_api.test").debug("claims %s", {"sid": sid})
        assert sid not in caplog.text

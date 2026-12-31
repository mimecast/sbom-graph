"""Tests for configuration module."""

import os
from unittest.mock import patch

import pytest

from sbom_graph_api.config import (
    AppConfig,
    FalkorDBConfig,
    JWTConfig,
    get_config,
    reset_config,
    secret_from_env_or_file,
)


class TestSecretFromEnvOrFile:
    """Tests for secret_from_env_or_file helper."""

    def test_prefers_file_over_env(self, tmp_path, monkeypatch):
        key_file = tmp_path / "key"
        key_file.write_text("  from-file  \n", encoding="utf-8")
        monkeypatch.setenv("MY_KEY_FILE", str(key_file))
        monkeypatch.setenv("MY_KEY", "from-env")
        assert secret_from_env_or_file("MY_KEY") == "from-file"

    def test_env_when_no_file_var(self, monkeypatch):
        monkeypatch.setenv("MY_KEY", "value")
        assert secret_from_env_or_file("MY_KEY") == "value"

    def test_default_when_unset(self, monkeypatch):
        monkeypatch.delenv("MY_KEY", raising=False)
        assert secret_from_env_or_file("MY_KEY", "def") == "def"

    def test_jwt_from_file(self, tmp_path, monkeypatch):
        p = tmp_path / "jwt"
        p.write_text("jwt-from-disk", encoding="utf-8")
        monkeypatch.setenv("JWT_SECRET_KEY_FILE", str(p))
        monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
        cfg = JWTConfig.from_env()
        assert cfg.secret_key == "jwt-from-disk"


class TestFalkorDBConfig:
    """Tests for FalkorDBConfig class."""

    def _kwargs(self, **overrides):
        base = {
            "host": "h",
            "port": 6379,
            "password": None,
            "graph_name": "g",
            "socket_timeout": 30.0,
            "socket_connect_timeout": 10.0,
            "internal_label": "INTERNAL",
            "ssl": False,
            "ssl_ca_certs": None,
        }
        base.update(overrides)
        return base

    def test_rejects_unsafe_internal_label(self):
        """SECURITY (CWE-943): an internal_label that isn't a safe Cypher
        identifier must be rejected — it is interpolated into Cypher labels."""
        import pytest

        for bad in ["INTERNAL' OR 1=1 //", "Bad Label", "1NTERNAL", "x;y", ""]:
            with pytest.raises(ValueError):
                FalkorDBConfig(**self._kwargs(internal_label=bad))

    def test_rejects_label_with_trailing_newline(self):
        """``re.match`` with ``$`` let "INTERNAL\\n" through; the label is
        interpolated into Cypher, so it must match in full (review L5)."""
        with pytest.raises(ValueError):
            FalkorDBConfig(**self._kwargs(internal_label="INTERNAL\n"))

    def test_accepts_safe_internal_label(self):
        cfg = FalkorDBConfig(**self._kwargs(internal_label="INTERNAL"))
        assert cfg.internal_label == "INTERNAL"

    # Positive tests

    def test_from_env_with_defaults(self, monkeypatch):
        """Test loading config with default values."""
        # Delete any existing environment variables to test defaults
        for var in [
            "FALKORDB_HOST",
            "FALKORDB_PORT",
            "FALKORDB_PASSWORD",
            "FALKORDB_GRAPH_NAME",
            "FALKORDB_SOCKET_TIMEOUT",
            "FALKORDB_CONNECT_TIMEOUT",
            "FALKORDB_INTERNAL_LABEL",
        ]:
            monkeypatch.delenv(var, raising=False)

        config = FalkorDBConfig.from_env()

        assert config.host == "localhost"
        assert config.port == 6379
        assert config.password is None
        # Requirement moved (threat model L12): one default graph name for every
        # component, the Helm default `acme-corp`; the API used `acme_corp`, so a
        # deployment without FALKORDB_GRAPH_NAME read a different graph.
        assert config.graph_name == "acme-corp"
        assert config.internal_label == "INTERNAL"

    def test_from_env_with_custom_values(self):
        """Test loading config with custom environment values."""
        env_vars = {
            "FALKORDB_HOST": "custom-host",
            "FALKORDB_PORT": "6380",
            "FALKORDB_PASSWORD": "secret123",
            "FALKORDB_GRAPH_NAME": "custom-graph",
        }
        with patch.dict(os.environ, env_vars, clear=True):
            config = FalkorDBConfig.from_env()

        assert config.host == "custom-host"
        assert config.port == 6380
        assert config.password == "secret123"
        assert config.graph_name == "custom-graph"

    def test_from_env_with_partial_values(self):
        """Test loading config with some custom values."""
        env_vars = {
            "FALKORDB_HOST": "partial-host",
        }
        with patch.dict(os.environ, env_vars, clear=True):
            config = FalkorDBConfig.from_env()

        assert config.host == "partial-host"
        assert config.port == 6379  # default
        assert config.password is None  # default
        assert config.graph_name == "acme-corp"  # default (L12, see above)

    def test_from_env_prefers_k8s_service_link_host(self, monkeypatch):
        """When the service-link opt-in is on, ClusterIP overrides Cluster DNS.

        Service-link fallback is **opt-in** (``FALKORDB_USE_SERVICE_LINK=true``)
        because substituting a ClusterIP into a TLS connection URL breaks
        certificate verification when the cert SAN is the cluster DNS name --
        see ``sbom_graph_model.k8s_service_host`` for the full rationale.
        This test verifies the opt-in path; a companion test below verifies
        that the default-off behaviour preserves the DNS hostname.
        """
        monkeypatch.delenv("FALKORDB_HOST", raising=False)
        monkeypatch.setenv("FALKORDB_USE_SERVICE_LINK", "true")
        monkeypatch.setenv(
            "FALKORDB_HOST",
            "sbom-graph-falkordb.sbom-graph.svc.cluster.local",
        )
        monkeypatch.setenv("SBOM_GRAPH_FALKORDB_SERVICE_HOST", "10.96.1.2")
        config = FalkorDBConfig.from_env()
        assert config.host == "10.96.1.2"

    def test_from_env_default_keeps_dns_host(self, monkeypatch):
        """Without the opt-in, the FALKORDB_HOST DNS name must pass through.

        Regression guard: if someone re-enables eager service-link fallback,
        TLS connections will fail with ``CERTIFICATE_VERIFY_FAILED: IP
        address mismatch`` because the cert SAN is the cluster DNS name.
        """
        monkeypatch.delenv("FALKORDB_HOST", raising=False)
        monkeypatch.delenv("FALKORDB_USE_SERVICE_LINK", raising=False)
        monkeypatch.setenv(
            "FALKORDB_HOST",
            "sbom-graph-falkordb.sbom-graph.svc.cluster.local",
        )
        monkeypatch.setenv("SBOM_GRAPH_FALKORDB_SERVICE_HOST", "10.96.1.2")
        config = FalkorDBConfig.from_env()
        assert config.host == "sbom-graph-falkordb.sbom-graph.svc.cluster.local"

    # Negative tests

    def test_from_env_with_invalid_port(self):
        """Test that invalid port value raises ValueError."""
        env_vars = {
            "FALKORDB_PORT": "not-a-number",
        }
        with patch.dict(os.environ, env_vars, clear=True):
            with pytest.raises(ValueError):
                FalkorDBConfig.from_env()

    def test_from_env_with_empty_port(self):
        """Test that empty port falls back to default."""
        env_vars = {
            "FALKORDB_PORT": "",
        }
        with patch.dict(os.environ, env_vars, clear=True):
            with pytest.raises(ValueError):
                FalkorDBConfig.from_env()


class TestAppConfig:
    """Tests for AppConfig class."""

    # Positive tests

    def test_from_env_with_defaults(self):
        """Test loading app config with defaults."""
        with patch.dict(os.environ, {}, clear=True):
            config = AppConfig.from_env()

        assert config.debug is False
        # Requirement changed 2026-12-30: the development server defaults to
        # loopback (was 0.0.0.0) so the Werkzeug debugger is never exposed.
        assert config.host == "127.0.0.1"
        assert config.port == 8080
        assert config.secret_key == "dev-secret-key-change-in-production"
        assert config.falkordb is not None

    def test_from_env_with_debug_true(self):
        """Test debug mode enabled."""
        env_vars = {"FLASK_DEBUG": "true"}
        with patch.dict(os.environ, env_vars, clear=True):
            config = AppConfig.from_env()

        assert config.debug is True

    def test_from_env_with_debug_false(self):
        """Test debug mode disabled explicitly."""
        env_vars = {"FLASK_DEBUG": "false"}
        with patch.dict(os.environ, env_vars, clear=True):
            config = AppConfig.from_env()

        assert config.debug is False

    def test_from_env_with_custom_values(self):
        """Test loading app config with custom values."""
        env_vars = {
            "FLASK_DEBUG": "TRUE",  # case insensitive
            "FLASK_HOST": "127.0.0.1",
            "FLASK_PORT": "5000",
            "FLASK_SECRET_KEY": "my-secret",
        }
        with patch.dict(os.environ, env_vars, clear=True):
            config = AppConfig.from_env()

        assert config.debug is True
        assert config.host == "127.0.0.1"
        assert config.port == 5000
        assert config.secret_key == "my-secret"

    # Negative tests

    def test_from_env_with_invalid_flask_port(self):
        """Test invalid Flask port raises error."""
        env_vars = {"FLASK_PORT": "invalid"}
        with patch.dict(os.environ, env_vars, clear=True):
            with pytest.raises(ValueError):
                AppConfig.from_env()


class TestGetConfig:
    """Tests for get_config singleton function."""

    def setup_method(self):
        """Reset config before each test."""
        reset_config()

    def teardown_method(self):
        """Reset config after each test."""
        reset_config()

    def test_get_config_returns_singleton(self):
        """Test that get_config returns the same instance."""
        with patch.dict(os.environ, {}, clear=True):
            config1 = get_config()
            config2 = get_config()

        assert config1 is config2

    def test_reset_config_clears_singleton(self):
        """Test that reset_config clears the singleton."""
        with patch.dict(os.environ, {"FLASK_HOST": "first"}, clear=True):
            config1 = get_config()
            assert config1.host == "first"

        reset_config()

        with patch.dict(os.environ, {"FLASK_HOST": "second"}, clear=True):
            config2 = get_config()
            assert config2.host == "second"

        assert config1 is not config2

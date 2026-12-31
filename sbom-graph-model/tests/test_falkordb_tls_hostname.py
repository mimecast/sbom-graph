"""FalkorDB TLS verifies the server's host name (CWE-297).

The ``falkordb`` client defaults ``ssl_check_hostname=False`` and passes it
to redis-py explicitly, overriding redis-py's secure default. Before this fix
``Persistence`` set the flag only for IPv4-literal hosts (to ``False``), so a
TLS connection by DNS name accepted any certificate the CA had signed, for any
name. These tests check the rule and, end to end, that a real handshake with a
certificate for another name is refused.
"""

from __future__ import annotations

import shutil
import socket
import ssl
import subprocess
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from sbom_graph_model import Persistence
from sbom_graph_model.falkordb_tls import hostname_check_kwargs


class TestHostnameCheckRule:
    def test_dns_host_with_tls_checks_hostname(self) -> None:
        assert hostname_check_kwargs(
            "falkordb.ns.svc.cluster.local", ssl=True, mutual_tls=False
        ) == {"ssl_check_hostname": True}

    def test_ipv4_host_with_mutual_tls_disables_check(self) -> None:
        assert hostname_check_kwargs("10.0.0.7", ssl=True, mutual_tls=True) == {
            "ssl_check_hostname": False
        }

    def test_ipv4_host_without_mutual_tls_is_refused(self) -> None:
        with pytest.raises(ValueError, match="mutual TLS is required"):
            hostname_check_kwargs("10.0.0.7", ssl=True, mutual_tls=False)

    def test_no_tls_adds_nothing(self) -> None:
        assert hostname_check_kwargs("localhost", ssl=False, mutual_tls=False) == {}


def test_persistence_passes_hostname_check_for_dns_host() -> None:
    with patch("sbom_graph_model.persistence.FalkorDB") as fdb:
        fdb.return_value.select_graph.return_value = MagicMock()
        Persistence(
            host="db.example.com", port=6380, graph_name="g", password="", ssl=True
        )
    assert fdb.call_args.kwargs["ssl_check_hostname"] is True


# --- End to end: a real TLS handshake --------------------------------------

_OPENSSL = shutil.which("openssl")


def _make_ca_and_cert(tmp: Path, cert_name: str) -> tuple[Path, Path, Path]:
    """Create a throwaway CA and a server certificate for ``cert_name``."""

    def run(*args: str) -> None:
        subprocess.run([_OPENSSL or "openssl", *args], check=True, capture_output=True)

    ca_key, ca_crt = tmp / "ca.key", tmp / "ca.crt"
    key, csr, crt = tmp / "srv.key", tmp / "srv.csr", tmp / "srv.crt"
    ext = tmp / "ext.cnf"
    # Python 3.13+ verifies strictly (VERIFY_X509_STRICT): the CA needs
    # CA:TRUE and keyCertSign, and the leaf needs an Authority Key Identifier.
    ca_ext = tmp / "ca.cnf"
    ca_ext.write_text(
        "[req]\ndistinguished_name=dn\n[dn]\n[v3_ca]\n"
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n"
    )
    ext.write_text(
        f"subjectAltName=DNS:{cert_name}\nbasicConstraints=CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
    )
    run(
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        str(ca_key),
        "-out",
        str(ca_crt),
        "-days",
        "1",
        "-subj",
        "/CN=test-ca",
        "-config",
        str(ca_ext),
        "-extensions",
        "v3_ca",
    )
    run(
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        str(key),
        "-out",
        str(csr),
        "-subj",
        f"/CN={cert_name}",
    )
    run(
        "x509",
        "-req",
        "-in",
        str(csr),
        "-CA",
        str(ca_crt),
        "-CAkey",
        str(ca_key),
        "-CAcreateserial",
        "-out",
        str(crt),
        "-days",
        "1",
        "-extfile",
        str(ext),
    )
    return ca_crt, crt, key


def _serve_tls_once(crt: Path, key: Path) -> tuple[int, threading.Thread]:
    """Accept one TLS connection (handshake only) on a free local port."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    srv = socket.create_server(("127.0.0.1", 0))
    port = srv.getsockname()[1]

    def serve() -> None:
        srv.settimeout(10)
        try:
            conn, _ = srv.accept()
            try:
                with ctx.wrap_socket(conn, server_side=True):
                    pass
            except ssl.SSLError, OSError:
                pass
        finally:
            srv.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return port, thread


def _error_chain(exc: BaseException) -> str:
    parts = []
    while exc is not None:
        parts.append(f"{type(exc).__name__}: {exc}")
        exc = exc.__cause__ or exc.__context__
    return " <- ".join(parts)


def _connect_error(tmp_path: Path, cert_name: str) -> str:
    """Connect ``Persistence`` to a TLS server holding a cert for ``cert_name``.

    The server only completes the handshake and closes, so every attempt ends
    in an error; the error chain says whether certificate checks failed.
    """
    ca, crt, key = _make_ca_and_cert(tmp_path, cert_name)
    port, thread = _serve_tls_once(crt, key)
    with pytest.raises(Exception) as info:
        Persistence(
            host="localhost",
            port=port,
            graph_name="g",
            password="",
            ssl=True,
            ssl_ca_certs=str(ca),
            socket_connect_timeout=5,
            socket_timeout=5,
        )
    thread.join(5)
    return _error_chain(info.value)


@pytest.mark.skipif(_OPENSSL is None, reason="openssl CLI not installed")
def test_handshake_accepts_certificate_for_the_host(tmp_path: Path) -> None:
    """Control: a valid certificate for ``localhost`` passes verification."""
    chain = _connect_error(tmp_path, "localhost")
    assert "certificate verify failed" not in chain.lower(), chain


@pytest.mark.skipif(_OPENSSL is None, reason="openssl CLI not installed")
def test_handshake_refuses_certificate_for_another_name(tmp_path: Path) -> None:
    """A CA-signed certificate for ``other.test`` is refused for ``localhost``."""
    chain = _connect_error(tmp_path, "other.test")
    assert "hostname mismatch" in chain.lower(), chain

"""The API's FalkorDB client verifies the server's host name (CWE-297).

The ``falkordb`` client defaults ``ssl_check_hostname=False``. Before this fix
``FalkorDBService`` never set it, so TLS to FalkorDB accepted a certificate
for any name signed by the CA. The rule is shared with ``Persistence``
(``sbom_graph_model.falkordb_tls``).
"""

from __future__ import annotations

import dataclasses
from unittest.mock import patch

import pytest

from sbom_graph_api.config import FalkorDBConfig
from sbom_graph_api.services.falkordb_service import FalkorDBService


def _config(host: str, **tls: object) -> FalkorDBConfig:
    base = FalkorDBConfig(
        host=host,
        port=6379,
        password="",
        graph_name="g",
        socket_timeout=1.0,
        socket_connect_timeout=1.0,
        internal_label="INTERNAL",
        ssl=True,
        ssl_ca_certs="/ca.crt",
    )
    return dataclasses.replace(base, **tls)


@patch("sbom_graph_api.services.falkordb_service.FalkorDB")
def test_dns_host_checks_hostname(fdb) -> None:
    _ = FalkorDBService(_config("falkordb.ns.svc.cluster.local")).db
    assert fdb.call_args.kwargs["ssl_check_hostname"] is True


@patch("sbom_graph_api.services.falkordb_service.FalkorDB")
def test_ipv4_host_with_mutual_tls_disables_check(fdb) -> None:
    cfg = _config("10.0.0.7", ssl_certfile="/c.crt", ssl_keyfile="/c.key")
    _ = FalkorDBService(cfg).db
    assert fdb.call_args.kwargs["ssl_check_hostname"] is False


@patch("sbom_graph_api.services.falkordb_service.FalkorDB")
def test_ipv4_host_without_mutual_tls_is_refused(fdb) -> None:
    with pytest.raises(ValueError, match="mutual TLS is required"):
        _ = FalkorDBService(_config("10.0.0.7")).db
    fdb.assert_not_called()

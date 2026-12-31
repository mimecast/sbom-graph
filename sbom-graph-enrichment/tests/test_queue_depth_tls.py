"""The back-pressure queue-depth check uses the broker's TLS options (D18).

Requirement (threat model D18, 2026-12-30): ``_enrichment_queue_depth`` built
``redis.Redis.from_url(BROKER_URL)`` with no TLS options, unlike
``_broker_redis``. With broker TLS (the chart default) and a private CA the
connection fails, the check returns ``None`` ("unknown") and back-pressure
never applies. It must connect with ``app.conf.broker_use_ssl`` (CA, client
certificate, ``CERT_REQUIRED``; redis-py's hostname check left on).
"""

from __future__ import annotations

import ssl
from unittest.mock import MagicMock, patch

from sbom_graph_enrichment import tasks

TLS = {
    "ssl_cert_reqs": ssl.CERT_REQUIRED,
    "ssl_ca_certs": "/etc/falkordb-tls/ca.crt",
    "ssl_certfile": "/etc/falkordb-tls/tls.crt",
    "ssl_keyfile": "/etc/falkordb-tls/tls.key",
}


def _depth_with(conf_ssl):
    client = MagicMock()
    client.llen.return_value = 7
    with (
        patch.dict(tasks.app.conf, {"broker_use_ssl": conf_ssl}),
        patch.object(tasks.redis.Redis, "from_url", return_value=client) as from_url,
    ):
        depth = tasks._enrichment_queue_depth()
    return depth, from_url, client


class TestQueueDepthTls:
    def test_tls_options_reach_the_client(self) -> None:
        depth, from_url, _client = _depth_with(dict(TLS))
        from_url.assert_called_once_with(tasks.BROKER_URL, **TLS)
        kwargs = from_url.call_args.kwargs
        assert kwargs["ssl_cert_reqs"] == ssl.CERT_REQUIRED
        assert "ssl_check_hostname" not in kwargs  # redis-py default: checked
        assert depth == 7

    def test_depth_is_read_from_the_enrichment_queue(self) -> None:
        depth, from_url, client = _depth_with(None)
        from_url.assert_called_once_with(tasks.BROKER_URL)
        client.llen.assert_called_once_with("enrichment")
        client.close.assert_called_once()
        assert depth == 7

    def test_unreachable_broker_is_unknown(self) -> None:
        with (
            patch.dict(tasks.app.conf, {"broker_use_ssl": dict(TLS)}),
            patch.object(
                tasks.redis.Redis, "from_url", side_effect=ConnectionError("down")
            ),
        ):
            assert tasks._enrichment_queue_depth() is None

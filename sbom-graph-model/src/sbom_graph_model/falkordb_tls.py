"""TLS host-name verification rule for FalkorDB clients (CWE-297).

The ``falkordb`` client's constructor defaults ``ssl_check_hostname=False`` and
passes that to redis-py explicitly, which overrides redis-py's secure default.
Every FalkorDB client in this repository therefore sets the flag itself, from
this one rule:

* a DNS host name is verified against the server certificate;
* an IPv4-literal host cannot be (the chart's certificates name the Service's
  DNS names), so verification is off and mutual TLS is required instead: the
  client certificate still authenticates the channel.
"""

from __future__ import annotations

import re

_IPV4_LITERAL = re.compile(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})")


def host_is_ipv4_literal(host: str) -> bool:
    """Return True when ``host`` is a dotted-quad IPv4 address."""
    m = _IPV4_LITERAL.fullmatch(host.strip())
    return m is not None and all(0 <= int(g) <= 255 for g in m.groups())


def hostname_check_kwargs(host: str, *, ssl: bool, mutual_tls: bool) -> dict[str, bool]:
    """Return the ``ssl_check_hostname`` keyword for a ``FalkorDB(...)`` call.

    Args:
        host: The host the client connects to.
        ssl: Whether the connection uses TLS.
        mutual_tls: Whether a client certificate and key are configured.

    Returns:
        ``{}`` without TLS, otherwise ``{"ssl_check_hostname": ...}``.

    Raises:
        ValueError: TLS to an IPv4-literal host without mutual TLS.
    """
    if not ssl:
        return {}
    if not host_is_ipv4_literal(host):
        return {"ssl_check_hostname": True}
    if not mutual_tls:
        raise ValueError(
            "FalkorDB TLS to an IPv4-literal host disables hostname "
            "verification; mutual TLS is required in this mode. Provide "
            "both a client certificate and key (FALKORDB_CLIENT_CERT / "
            "FALKORDB_CLIENT_KEY) or connect via the Service DNS name."
        )
    return {"ssl_check_hostname": False}

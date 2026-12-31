# 15 — Dependencies (DEP·)

| Prompt | Element | Outcome | ID | Title | Category | Severity | Note |
|---|---|---|---|---|---|---|---|
| DEP·falkordb-server | `falkordb/falkordb-server:v4.24.1` (was v4.18.11, upgraded 2026-12-30 for Redis security fixes) | finding | O4 | FalkorDB SSPLv1 and ldap3 LGPL-3 carry licence obligations that constrain deployment | Cross-cutting | Medium | accepted |
| DEP·falkordb-server | Query engine of v4.24.1: four defects found 2026-12-30/31 (indexed-string whitespace, range upper bound, OPTIONAL MATCH filter, `min()` over lists with nulls) | finding | T28 | — | STRIPED-T | High | worked around in code; not reported upstream |
| DEP·falkordb | Python client 1.x | no exposure | — | — | — | — | MIT, active; parameterised queries throughout |
| DEP·flask | Flask and Werkzeug 3.x | finding | S4 | — | STRIPED-S | Medium | `ProxyFix` trusts `X-Forwarded-For` |
| DEP·flask-jwt-extended | API | finding | S1 | — | STRIPED-S | High | no blocklist loader registered |
| DEP·flask-jwt-extended | listener `pyproject.toml:14` | finding | O6 | Unused or misplaced runtime dependencies: flask-jwt-extended in the listener, flask-login in the API, types-requests at listener runtime | Cross-cutting | Info | |
| DEP·flask-login | API `pyproject.toml` | finding | O6 | Unused or misplaced runtime dependencies: flask-jwt-extended in the listener, flask-login in the API, types-requests at listener runtime | Cross-cutting | Info | from the API component model |
| DEP·flask-wtf | 1.x | finding | AP1 | — | API | Medium | blueprint-wide exemption |
| DEP·ldap3 | 2.x | finding | T2 | — | STRIPED-T | Medium | plaintext by default |
| DEP·celery | celery and kombu 5.x | no exposure | — | — | — | — | JSON-only serializer |
| DEP·httpx | 0.x | no exposure | — | — | — | — | fixed hosts, timeouts |
| DEP·cryptography | 46.x | no exposure | — | — | — | — | patched release floor `>=46.0.5` |
| DEP·requests | 2.x | no exposure | — | — | — | — | pinned CA bundle in the listener |
| DEP·pandas | 2.x | no exposure | — | — | — | — | used for report shaping only, no file parsing of user input |
| DEP·openpyxl | 3.1 | no exposure | — | — | — | — | writes exports only; never parses uploaded workbooks |
| DEP·pyvis | 0.3 | no exposure | — | — | — | — | renders server-built graphs; labels escaped |
| DEP·endoflife-date | endoflife.date API | finding | T8 | — | STRIPED-T | Medium | community data, no SLA |
| DEP·notices | Third-party licence notices in images | finding | O5 | Third-party licence notices are not shipped with images | Cross-cutting | Low | |

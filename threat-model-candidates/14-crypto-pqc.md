# 14 — Cryptography and PQC

| Prompt | Element | Outcome | ID | Title | Category | Severity | Note |
|---|---|---|---|---|---|---|---|
| PQC-01 | Crypto inventory in `00-scope.md` | no exposure | — | — | — | — | every TLS, signing, hashing and encryption use is listed |
| PQC-02 | Graph traffic and stored SBOM data | no exposure | — | — | — | — | internal vulnerability data loses value well before 2030 |
| PQC-03 | Ingress TLS and FalkorDB TLS | no exposure | — | — | — | — | hybrid groups follow the OpenSSL in the images and the operator's ingress; data is short-lived |
| PQC-04 | Long-lived signatures | no exposure | — | — | — | — | the system signs nothing that must be trusted past 2030; C3 covers image signing |
| PQC-05 | `JWT_ALGORITHM`, Fernet and HMAC-SHA1 choices | no exposure | — | — | — | — | JWT algorithm is configurable; webhook algorithm is fixed by Sonatype |
| PQC-06 | Chart-generated FalkorDB CA and certificates in `tls-secret.yaml` | finding | PQ1 | FalkorDB certificates in the default (chart-generated) mode expire unless Helm runs inside the renewal window | Crypto | Medium | renewal on upgrade and opt-in cert-manager mode added; an un-upgraded default install still breaks mTLS for every component at once |
| PQC-07 | Token and certificate sizes | no exposure | — | — | — | — | no constrained devices or size-limited fields |
| PQC-08 | Fernet encryption of stored API tokens in `token_storage.py` | finding | PQ2 | Stored API tokens are encrypted under one Fernet key with no rotation path | Crypto | Low | |
| PQC-09 | Python `cryptography`, OpenSSL in images, Traefik | no exposure | — | — | — | — | each has a published PQ roadmap |
| PQC-10 | Crypto migration plan | finding | PQ3 | No owner or plan exists for crypto migration | Crypto | Info | |

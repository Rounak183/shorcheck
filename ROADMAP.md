# Roadmap

Same rules at every milestone: read-only, metadata only (never secret values),
evidence on every finding, an owner on every item.

## M1: live endpoints (done)

TLS (hybrid X25519MLKEM768 support via a hand-built ClientHello, legacy versions,
static RSA key exchange, certificate), SSH KEXINIT, DNSSEC; rules with quantum risk
classes; Markdown and JSON reports; `shorcheck` CLI (alias `portero`).

## M2: Google Cloud collectors

Read the configuration behind the endpoints, so findings can be attributed to the
setting and the owner that controls it (provider vs. team).

- Load balancer SSL policies: profile, minimum TLS version, custom cipher lists;
  link each policy to the forwarding rules / target proxies that use it.
- Certificates: Certificate Manager and classic managed / self-managed SSL
  certificates (key type, expiry, managed vs. uploaded).
- Cloud SQL: `ssl_mode` (allowed vs. enforced vs. verified), server CA.
- Cloud KMS: key algorithms, protection level, rotation period.
- Service-account keys: user-managed keys, algorithm, age (metadata only, never
  the key material).
- Documented minimum IAM role, built from read-only permissions
  (`compute.sslPolicies.list`, `certificatemanager.certs.list`,
  `cloudsql.instances.list`, `cloudkms.cryptoKeys.list`,
  `iam.serviceAccountKeys.list`, ...), with a custom-role definition file.
- Diff mode: compare two scan results and report what changed.

## M3: standard outputs and code

- CycloneDX 1.6 CBOM (cryptographic assets, `cryptoProperties`, dependencies
  between endpoint, certificate and key).
- SARIF output for code-scanning UIs.
- A ready-made CI job (GitHub Actions / GitLab CI).
- Source code: wrap an existing code scanner (e.g. CBOMkit / sonar-cryptography)
  and merge its CBOM into ours, rather than building another one.

## M4: more clouds, policies and runtime

- AWS (ELB/CloudFront security policies, ACM, RDS `rds.force_ssl`, KMS) and Azure
  (Front Door / App Gateway TLS policies, Key Vault, Azure SQL minimal TLS).
- Policy packs mapping findings to NIST IR 8547 (transition timeline), CNSA 2.0,
  and regulator-specific controls.
- Optional runtime plugins, e.g. PostgreSQL `pg_stat_ssl` to see which client
  connections really use TLS.

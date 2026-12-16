# Roadmap

Same rules at every milestone: read-only, metadata only (never secret values),
evidence on every finding, an owner on every item.

## M1: live endpoints (done)

TLS (hybrid X25519MLKEM768 support via a hand-built ClientHello, legacy versions,
static RSA key exchange, certificate), SSH KEXINIT, DNSSEC; rules with quantum risk
classes; Markdown and JSON reports; `shorcheck` CLI (alias `portero`).

## M1.5: basic code scan (done)

`shorcheck code PATH|GIT_URL`: a first, simple scanner for source code and
configuration, so teams can see where classical crypto lives in their repos.

- Python via `ast` (pyca/cryptography, PyCryptodome, paramiko, PyJWT/python-jose,
  hashlib, ssl, liboqs); JS/TS, Go, nginx/Apache, sshd_config, Terraform SSL
  policies and DB connection strings via careful line patterns.
- Committed private keys reported by path and type only; all snippets redacted.
- Rules `PQC-CODE-*`, `HYG-CODE-*`, `HYG-SECRET-001` with the same quantum risk classes.
- Test code tagged and left out of the counts; owners from `CODEOWNERS`.
- Validation corpus (`corpus/repos.txt`, `scripts/run_corpus.py`) with a reviewed
  false-positive rate before release.

Next small steps: per-repo overrides for test folders (`.shorcheck.toml`),
call-level Go detection. Java/Kotlin/Scala and Spring/Tomcat TLS config: **done in
0.9.0** (JCA `getInstance` calls, BouncyCastle, OkHttp, jjwt/Nimbus/auth0 JWT).
Dependency scan (manifests and lockfiles for Python, Node, Go, Maven/Gradle, Rust;
crypto libraries in the inventory and the CBOM, unmaintained ones and Go < 1.24
flagged): **done in 0.11.0**. Still to do: Ruby, PHP and .NET manifests.

One command for a whole project (`shorcheck .`: code, dependencies, the hostnames
the repo serves and its AWS / Google Cloud account, asking first, in one report
with a "What was checked" summary): **done in 0.11.0**.

Data in AWS (S3 bucket TLS policies, DynamoDB tables, a live TLS test of the S3 and
DynamoDB endpoints in use; Terraform checks for S3, RDS parameter groups, KMS key
specs and ACM key algorithms): **done in 0.12.0**. Several AWS accounts in one
project scan (deployment, data, production), with a check of profile names as they
are typed: **done in 0.14.0**. Next: ElastiCache, OpenSearch,
MSK and DocumentDB in-transit TLS; the client side (OpenSSL / Go versions in
Dockerfiles and base images).

## M2: Google Cloud collectors

**Done in 0.5.0** (`shorcheck gcp`); diff mode (`--baseline`) in 0.6.0. Data in
Google Cloud (AlloyDB TLS mode, Memorystore for Redis in-transit encryption, Cloud
Storage, Firestore/Datastore, Spanner and Bigtable at rest, a live TLS test of the
Google endpoints in use; Terraform checks for Cloud SQL `ssl_mode`, AlloyDB,
Memorystore, Cloud KMS algorithms and storage): **done in 0.13.0**. Still to do: GKE
ingress / Gateway TLS, Cloud Run and App Engine custom domains, Pub/Sub, BigQuery,
VPN (IKE).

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
- Diff mode: compare two scan results and report what changed. **Done in
  0.6.0** (`--baseline FILE` for `scan`, `code` and `gcp`; `baseline` and
  `baseline-ref` in the GitHub Action).
- Visual report for people. **Done in 0.8.0** (`--format html` for every
  command: one self-contained page with charts, filters and evidence).

## M3: standard outputs and code

- CycloneDX 1.6 CBOM (cryptographic assets, `cryptoProperties`, dependencies
  between endpoint, certificate and key). **Done in 0.4.0** (`--format cbom` for
  `code` and `scan`; `cbom-file` in the GitHub Action).
- SARIF output for code-scanning UIs. **Done in 0.3.0** (`shorcheck code
  --format sarif`, plus `--fail-on` for CI gates).
- A ready-made CI job. **GitHub Action done in 0.3.0** (`uses:
  Rounak183/shorcheck@v0.3.0`); GitLab CI template still to do.
- Source code, deep scan: wrap an existing code scanner (e.g. CBOMkit /
  sonar-cryptography, with data-flow analysis) and merge its CBOM into ours. The
  M1.5 pattern scanner stays as the fast, dependency-free first pass.

## M4: more clouds, policies and runtime

- AWS (ELB/CloudFront security policies, ACM, RDS `rds.force_ssl`, KMS).
  **Done in 0.7.0** (`shorcheck aws`: ALB/NLB and Classic Load Balancers,
  CloudFront, API Gateway custom domains, ACM and IAM certificates, KMS including
  ML-DSA / ML-KEM keys, RDS/Aurora TLS and CA, EC2 key pairs). Still to do:
  default execute-api endpoints, ElastiCache/MSK/OpenSearch in-transit TLS,
  Site-to-Site VPN, several accounts per run (AWS Organizations).
- Azure (Front Door / App Gateway TLS policies, Key Vault, Azure SQL minimal TLS).
- Policy packs mapping findings to NIST IR 8547 (transition timeline), CNSA 2.0,
  and regulator-specific controls.
- Optional runtime plugins, e.g. PostgreSQL `pg_stat_ssl` to see which client
  connections really use TLS.

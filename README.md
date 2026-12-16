# shorcheck

*Portero* (Spanish): goalkeeper. shorcheck is the goalkeeper that stops Shor's algorithm before it scores.

**Post-quantum cryptography inventory for code, cloud and live endpoints.**

shorcheck builds an evidence-based inventory of the cryptography your systems
actually use, rates each item's exposure to a future quantum computer, and writes a
report you can hand to an auditor or regulator.

It reads three kinds of source: **live endpoints** (TLS, SSH, DNSSEC:
`shorcheck scan`), **source code and configuration** (`shorcheck code`) and
**cloud configuration** on Google Cloud (`shorcheck gcp`) and AWS
(`shorcheck aws`). Output is Markdown, JSON, SARIF and CycloneDX 1.6 CBOM, with a
diff mode for CI (see [ROADMAP.md](ROADMAP.md) for what comes next).

## Why

Shor's algorithm breaks RSA and elliptic-curve cryptography. Encrypted traffic
recorded today can be decrypted once a large enough quantum computer exists
("harvest now, decrypt later"), which makes **key exchange** the urgent part.
NIST has standardised the replacements: ML-KEM (FIPS 203) for key exchange,
ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) for signatures. Browsers and large
providers already negotiate the hybrid group `X25519MLKEM768` by default.

In practice most findings are not in source code but in configuration and live
behaviour: TLS policies that still allow TLS 1.0, static RSA key exchange,
missing DNSSEC, and post-quantum support nobody has tested. shorcheck checks
those directly.

## Principles

- **Read-only, always.** Probes send a hello and read the answer. They never
  complete a key exchange, log in, or read secret values; only metadata
  (algorithms, key sizes, names, dates).
- **Evidence for everything.** Every finding carries the method, timestamp, raw
  result and an equivalent `openssl`/`dig`/`ssh` command to reproduce it by hand.
- **Every item has an owner**: who can actually change it (provider vs. your team).
- **Independent of the local OpenSSL.** The post-quantum and legacy TLS checks
  use hand-built ClientHellos, so an old OpenSSL on the scanning machine does not
  produce false "not supported" results.

## Install

```bash
pipx install shorcheck      # or: pip install shorcheck   (Python >= 3.10)
```

For Google Cloud scans with Application Default Credentials: `pipx install
"shorcheck[gcp]"` (without the extra, shorcheck uses the `gcloud` CLI for a token).
For AWS scans: `pipx install "shorcheck[aws]"` (adds boto3).

From a checkout, for development: `pip install -e ".[dev]"`.

This installs the `shorcheck` command. El Portero fans can type `portero` instead: it is the same command.

## Use

```bash
cd my-service
shorcheck .
```

That is the whole command. For a folder (or an https git URL) shorcheck runs every
check it can, in this order, and puts everything in **one report**:

1. **Code**: cryptography in the source and config (Python, JS/TS, Go, Java, Kotlin,
   Scala, nginx, sshd, Terraform, Spring/Tomcat).
2. **Dependencies**: crypto libraries in `requirements.txt`, `pyproject.toml`,
   `package.json` and lockfiles, `go.mod`, Maven/Gradle and Cargo files.
3. **Live endpoints**: the hostnames the project serves, found in its Kubernetes
   Ingress / Gateway, cert-manager, Helm values, Terraform, nginx or `CNAME` files.
   shorcheck lists them and asks before it sends one TLS handshake to each.
4. **AWS / Google Cloud**: when the repository deploys there (Terraform providers,
   CDK/SAM/Serverless, `app.yaml`, `.firebaserc`, CI auth actions, cloud SDKs among
   the dependencies), shorcheck asks for the AWS profile or GCP project to read.
   Press Enter to skip. Cloud scans are read-only. A project spread over several
   AWS accounts (say, one it is deployed to and one for development data) can be
   read in one go: answer with several profiles, separated by commas. A profile
   name that is not configured on the machine is asked again straight away.

The report is saved as `shorcheck-NAME.html` **in the current folder** and opened
in your browser. Its first card, **What was checked**, lists every check as done,
skipped (and why) or failed, so an empty report is never mistaken for "all clear".

```bash
shorcheck https://github.com/org/repo         # a public repo (shallow clone, deleted after)
shorcheck example.com api.example.com:8443    # only live TLS endpoints
shorcheck ssh://example.com                   # a live SSH endpoint
```

Without a terminal (CI, a pipe) shorcheck never asks: it skips what it would have
asked about and says so in the report. Give the answers as options instead:

```bash
shorcheck . -y --aws-profile sandbox --aws-region eu-west-1 --gcp-project my-proj
shorcheck . --aws-profile deploy --aws-profile data   # two AWS accounts, one report
shorcheck . --host api.example.com     # an endpoint the repo does not name
shorcheck . --code-only                # code and dependencies only: no network, no questions
```

Other formats come from the `--out` extension:

```bash
shorcheck . --out report.md          # Markdown
shorcheck . --out shorcheck.sarif    # SARIF 2.1.0 for GitHub code scanning (code findings)
shorcheck . --out cbom.cdx.json      # CycloneDX 1.6 CBOM (algorithms, keys, protocols, libraries)
shorcheck . --out scan.json          # the full data model (also the --baseline input)
shorcheck . --baseline scan.json --fail-on high   # CI: only new findings fail
```

| Option | Meaning |
|---|---|
| `--out FILE` | where to write the report; the extension picks the format (`.html` `.md` `.json` `.sarif` `.cdx.json`) |
| `--format md\|html\|json\|sarif\|cbom` | force a format; with `--format` and no `--out` the report goes to stdout |
| `--no-open` | write the HTML but do not open it (automatic when `CI` is set) |
| `-y`, `--yes` | check the hostnames found in the repository without asking |
| `--host HOST[:PORT]` | also check this live TLS endpoint (repeatable) |
| `--aws-profile NAME`, `--aws-region R` | read this AWS account; both repeatable (one profile per account; regions default to those in the repo, else every enabled region). Each account gets its own row in "What was checked", and its findings are labelled `AWS · PROFILE` |
| `--gcp-project ID` | read this Google Cloud project (repeatable) |
| `--code-only` | only code and dependencies |
| `--owner TEAM` | record the owning team on every item |
| `--include-tests` | count findings in test code in the summary (they are always listed) |
| `--baseline FILE` | compare with an earlier JSON report (see [Diff mode](#diff-mode)) |
| `--fail-on SEVERITY` | exit with status 1 if a (new) finding of this severity or worse is found |
| `--no-dns`, `--timeout S` | endpoints: skip DNSSEC, per-connection timeout |

shorcheck never uses your default AWS credentials on its own: the project scan reads
an AWS account only for a profile you typed or passed.

The subcommands run one kind of scan with every option: `shorcheck code` (code and
dependencies), `shorcheck scan` (`--port`, `--ssh HOST`), `shorcheck gcp`,
`shorcheck aws` (see below). They follow the same output rules.

### Diff mode

Switching on `--fail-on` in an existing project would fail on everything that is
already there. Save a JSON report once, and compare later scans with it:

```bash
shorcheck . --code-only --out shorcheck-baseline.json         # once, e.g. on main
shorcheck . --code-only --baseline shorcheck-baseline.json --fail-on high  # later
```

With `--baseline`, every finding is marked **new**, **worse** (higher severity
or, in code, new matching lines) or **unchanged**, and the baseline's findings
that are gone are listed as **fixed**. `--fail-on` then counts only new and
worse findings. The Markdown report starts with a "Changes since the baseline"
section, SARIF results carry `baselineState`, and the JSON report has the
summary in `environment.baseline` and the state of each finding in its
`properties`.

Matching ignores line numbers, so moving code does not create new findings: a
code finding is matched on rule and file, and its lines on algorithm and the
(redacted) source line. A TLS certificate is matched by the endpoint that
presents it, so a renewed certificate is not new. A finding only counts as fixed
when the same repository, endpoint or Google Cloud project was scanned again
completely; one that could not be re-checked (for example a collector without
permission) is reported as such, not as fixed. The baseline must be a scan of the
same kind (a project scan, or `code`, `scan`, `gcp`, `aws`). In a project scan each
part is compared with the same part of the baseline; a part that was skipped this
time proves nothing, so its findings are not counted as fixed.

## Use in GitHub Actions

The repository is also a GitHub Action. It scans the checked-out code, adds a
Markdown summary to the workflow run, and uploads SARIF to GitHub code scanning,
so findings appear in the Security tab and as annotations on pull requests.

```yaml
# .github/workflows/shorcheck.yml
name: shorcheck
on: [push, pull_request]
jobs:
  crypto:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # to upload SARIF
    steps:
      - uses: actions/checkout@v4
      - uses: Rounak183/shorcheck@v0.14.2
        with:
          fail-on: high          # optional: fail the job on high or critical findings
          # optional: in pull requests, fail only on what the pull request adds
          baseline-ref: ${{ github.event.pull_request.base.sha }}
```

Inputs: `path` (default `.`), `include-tests`, `fail-on`, `owner`, `upload`
(`false` to skip the code-scanning upload, e.g. on private repositories without
GitHub Advanced Security), `sarif-file` (default `shorcheck.sarif`), `package`
(pip requirement; defaults to the action's own version), `cbom-file` (also write
a CycloneDX CBOM, e.g. to keep as a build artifact), `baseline` (a JSON report
to compare with), `baseline-ref` (a git ref or commit to scan and compare with,
e.g. the pull request's base commit; the action checks it out in a separate
worktree, fetching it if the checkout is shallow) and `python-version`.

In SARIF every matching line is one result. Post-quantum "good news" findings and
test code (unless `include-tests`) are left out, and no source line is copied into
the file. GitHub takes an alert's severity from its rule, so a finding that
shorcheck downgraded (for example MD5 used as a cache key) shows the rule's
severity in the Security tab; the SARIF `level` and the `severity` property carry
the downgraded value.

## Use from Python

Other tools (CI jobs, agent pipelines) can call shorcheck directly. Import from
`shorcheck.api`: it is the stable interface; internal modules may change.

```python
from shorcheck.api import scan_code, scan_endpoints, summarize, render_markdown

result = scan_code(["."])  # local folders or public https git URLs
print(summarize(result))  # counts by severity, quantum risk and rule
open("crypto.md", "w").write(render_markdown(result))
open("crypto.json", "w").write(result.to_json())

live = scan_endpoints(["example.com"], ssh=["github.com"])
```

## What is checked

| Check | How |
|---|---|
| Hybrid post-quantum key exchange (`X25519MLKEM768`, 0x11EC) | Hand-built TLS 1.3 ClientHello offering only that group, with a well-formed ML-KEM-768 key share; the ServerHello `key_share` (or the alert) says whether the server accepts it |
| TLS 1.0 / 1.1 still accepted | Hand-built ClientHello capped at that version |
| TLS 1.2 static RSA key exchange (no forward secrecy) | Hand-built ClientHello offering only `TLS_RSA_*` suites |
| Negotiated version and cipher, certificate key type/size, signature algorithm, issuer, expiry, chain validity | Normal handshake via Python's `ssl` |
| SSH key exchange and host key algorithms, post-quantum hybrids (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) | Read the server's KEXINIT, then disconnect |
| DNSSEC | DNSKEY at the zone, DS at the parent, DNSKEY at the parent; algorithms recorded |

### Google Cloud configuration (`shorcheck gcp`)

```bash
gcloud auth application-default login          # once; or use a service account
shorcheck gcp --project my-project --out gcp.md
shorcheck gcp --project prod --project staging --owner platform --format json
shorcheck gcp --project my-project --only cloud-kms --format cbom --out kms.cdx.json
```

Read-only: shorcheck only sends `GET` requests, asks for the read-only
cloud-platform scope where the credentials allow it, and never reads secrets or
key material. The minimum permissions are in
[`deploy/gcp/shorcheck-reader-role.yaml`](deploy/gcp/shorcheck-reader-role.yaml),
a custom-role file you can create with `gcloud iam roles create`. A collector
whose API is not enabled or not permitted is listed under Coverage and skipped.

| Collector | What is read | Rules |
|---|---|---|
| `load-balancers` | SSL policies (profile, minimum TLS, enabled suites), target HTTPS/SSL proxies, forwarding rules, compute SSL certificates; frontends without a policy get Google's default (COMPATIBLE, TLS 1.0) | `HYG-GCP-TLS-001` minimum TLS below 1.2, `PQC-GCP-TLS-002` RSA key exchange suites, `HYG-GCP-CIPHER-001` 3DES; high when a frontend uses the policy, low when it is unattached |
| `certificate-manager` | Certificate Manager certificates (all locations) | shared certificate rules: `PQC-CERT-001`, `HYG-CERT-001` expiry, `HYG-CERT-003` small RSA |
| `cloud-sql` | `sslMode` / `requireSsl`, public IP, server CA certificate, disk encryption key | `HYG-GCP-SQL-001` unencrypted connections allowed (high with a public IP) |
| `alloydb` | every instance: `sslConfig.sslMode`, public IP, cluster encryption key | `HYG-GCP-ALLOYDB-001` unencrypted connections allowed (high with a public IP) |
| `memorystore` | Memorystore for Redis instances and clusters: `transitEncryptionMode`, AUTH, encryption key | `HYG-GCP-REDIS-001` no in-transit encryption (the default; it can only be chosen at creation) |
| `cloud-storage`, `firestore`, `spanner`, `bigtable` | buckets, databases and clusters: location, Google-managed or customer-managed (CMEK) key | inventory only: AES-256 at rest is quantum-safe, and Google's endpoints have no switch to allow plain HTTP |
| service endpoints | one TLS hello to each Google endpoint the projects' data is reached through (`storage`, `firestore`, `datastore`, `spanner`, `bigtable.googleapis.com`); off with `--no-endpoint-check` | the endpoint rules, owner Google, capped at low |
| `cloud-kms` | every key ring and key in every location: purpose, algorithm, protection level, rotation, version states (keys whose versions are all destroyed or scheduled for destruction are listed without findings) | `PQC-GCP-KMS-001` RSA decryption keys (key transport), `PQC-GCP-KMS-002` classical signing keys, `PQC-GCP-KMS-PQ-001` post-quantum keys (good news), `HYG-GCP-KMS-001` no or slow rotation |
| `service-account-keys` | user-managed keys: algorithm, origin, age, disabled (never the key) | `HYG-GCP-SAKEY-001` (high when older than 90 days or smaller than 2048 bits) |

The SSL policy does not say whether Google's front ends negotiate post-quantum key
exchange, so the report lists a `shorcheck scan IP:PORT` command for every
external frontend to check that live. In our test (December 2026) a global
external Application Load Balancer accepted `X25519MLKEM768` even with a
COMPATIBLE / TLS 1.0 policy: Google provides the post-quantum key exchange, and the
SSL policy decides what older clients can fall back to (TLS 1.0, RSA key exchange).

In our test (December 2026) the Storage, Firestore, Datastore, Spanner and Bigtable
endpoints all offered `X25519MLKEM768` in TLS 1.3, and also still accepted TLS 1.0 /
1.1 and RSA key exchange for older clients. That is Google's setting: what you
control is the client (OpenSSL 3.5+, Go 1.24+).

Tested end to end against a sandbox project with an HTTPS load balancer (one
frontend with a COMPATIBLE / TLS 1.0 policy, one without a policy), a MODERN
policy, compute and Certificate Manager certificates, a Cloud SQL instance that
allowed unencrypted connections, four KMS keys (AES, RSA decrypt, ECDSA sign,
ML-DSA-65 sign) and a user-managed service-account key: every resource was found
and every finding was correct; a full scan took about 20 seconds.

### AWS configuration (`shorcheck aws`)

```bash
aws sso login --profile my-profile             # or any normal AWS credentials
shorcheck aws --profile my-profile --out aws.md
shorcheck aws --profile prod --region eu-west-1 --region us-east-1 --owner platform
shorcheck aws --profile my-profile --only kms --format cbom --out kms.cdx.json
shorcheck aws --profile deploy --profile data --region eu-west-1   # several accounts
```

One account per run (the account of the credentials); by default every region
enabled for it. Read-only: the client refuses any API operation that is not a
`Describe*`, `List*` or `Get*` call, and never reads secrets or key material. The
minimum permissions are in
[`deploy/aws/shorcheck-reader-policy.json`](deploy/aws/shorcheck-reader-policy.json);
the AWS managed `SecurityAudit` policy also covers them. A collector that is not
permitted in a region is listed under Coverage (status `partial`) and skipped.

| Collector | What is read | Rules |
|---|---|---|
| `load-balancers` | ALB and NLB HTTPS/TLS listeners, their security policy (protocols and cipher list from `DescribeSSLPolicies`) and certificates | `HYG-AWS-TLS-001` minimum TLS below 1.2, `PQC-AWS-TLS-002` RSA key exchange suites, `HYG-AWS-CIPHER-001` 3DES, `PQC-AWS-TLS-001` no post-quantum key exchange (policy without `-PQ-`) |
| `classic-load-balancers` | Classic Load Balancer HTTPS/SSL listeners and their negotiation policy | the same TLS rules; Classic Load Balancers cannot offer post-quantum key exchange |
| `cloudfront` | distributions: viewer security policy (or the default `*.cloudfront.net` certificate, TLS 1.0), certificate, custom origins | `HYG-AWS-TLS-001`, `HYG-AWS-CF-ORIGIN-001` plaintext to the origin, `HYG-AWS-CF-ORIGIN-002` TLS below 1.2 to the origin, `HYG-AWS-CF-ORIGIN-003` S3 website endpoint origin (HTTP only by design) |
| `api-gateway` | REST and HTTP API custom domains: security policy, endpoint type, certificate | `HYG-AWS-TLS-001` (`TLS_1_0`), `PQC-AWS-TLS-001` (policies without `PQ`) |
| `acm` | every ACM certificate (all key types): key and signature algorithm, expiry, type | shared certificate rules: `PQC-CERT-001`, `HYG-CERT-001` expiry, `HYG-CERT-003` small RSA |
| `iam-server-certificates` | certificates uploaded to IAM (public certificate only) | shared certificate rules |
| `kms` | every KMS key: key spec, usage, state, manager, rotation (keys pending deletion are listed without findings) | `PQC-AWS-KMS-001` RSA decryption and ECDH key-agreement keys, `PQC-AWS-KMS-002` classical signing keys, `PQC-AWS-KMS-PQ-001` ML-DSA / ML-KEM keys (good news), `HYG-AWS-KMS-001` customer key without rotation |
| `rds` | RDS and Aurora instances: `rds.force_ssl` / `require_secure_transport` from the (cluster) parameter group, public access, server CA | `HYG-AWS-RDS-001` unencrypted connections allowed (high when public), `HYG-AWS-RDS-002` expired `rds-ca-2019` |
| `ec2-key-pairs` | EC2 SSH key pairs: type and age (never the key) | `PQC-AWS-SSHKEY-001` (low for RSA, info for ed25519) |
| `s3` | every bucket in the selected regions: bucket policy (a Deny on `aws:SecureTransport` = false, a `NumericLessThan` on `s3:TlsVersion`), default encryption (never an object) | `HYG-AWS-S3-001` bucket accepts requests without TLS |
| `dynamodb` | tables: encryption at rest (AWS owned, AWS managed or customer KMS key) | inventory only: DynamoDB data at rest is AES-256 |
| service endpoints | the regional S3 and DynamoDB endpoints the account's buckets and tables use (e.g. `s3.eu-west-1.amazonaws.com`), tested live with one TLS hello each (`--no-endpoint-check` to skip) | the endpoint TLS rules, attributed to AWS and capped at low severity: AWS runs these endpoints, you choose the clients |

Unlike Google Cloud, AWS makes post-quantum key exchange a setting: ALB and NLB
offer hybrid `X25519MLKEM768` only with the `...-PQ-2025-09` security policies
(opt-in since November 2025; the CLI, CloudFormation and CDK still default to
`ELBSecurityPolicy-2016-08`, which also allows TLS 1.0 and RSA key exchange), and
API Gateway only with its `SecurityPolicy_*PQ*` policies. CloudFront offers it
under every policy. The report lists a `shorcheck scan HOST:443` command for every
public frontend so you can confirm it live.

Your data in S3 and DynamoDB is AES-256 at rest, which a quantum computer does not
meaningfully weaken; the exposure is the connections. The S3 and DynamoDB endpoints
in `eu-west-1` already offer hybrid `X25519MLKEM768` (tested December 2026), so
whether your traffic to them is post-quantum depends on the client: OpenSSL 3.5 or
later (Python, Node) and Go 1.24 or later offer it by default. For RDS, the TLS
between your app and the database is set by the engine and the client; shorcheck
checks that TLS is enforced and which CA signs the server certificate.

Regions that an organization SCP denies are listed as skipped, not as failures, and
AWS error messages are stored without the caller's ARN (for SSO it contains the
user's login).

Tested read-only against a real development account (18 enabled regions, 7 of them
denied by SCP; CloudFront, ACM, KMS, RDS and EC2 key pairs) in about 16 seconds.
The configuration result for each public CloudFront frontend matched a live
`shorcheck scan`: post-quantum key exchange on both, TLS 1.0 accepted only on the
one that uses the default `*.cloudfront.net` certificate.

### Code, configuration and dependencies (`shorcheck .`, `shorcheck code`)

Files are read as text. Nothing from the repository is imported, built, executed
or installed. Skipped: `.git`, `node_modules`, `.venv`/`venv`, `dist`, `build`,
`vendor`, `third_party`, Maven/Gradle `target`/`.gradle` and similar folders,
nested worktree checkouts (`.claude/worktrees/`, any folder whose `.git` points into
`.../worktrees/`, so files are not counted twice), minified bundles, binary files and
files over 1 MB. Findings in test folders/files are tagged `test` and left out of
the summary counts; examples and docs are tagged `example`. Owners come from
`--owner` or the repository's `CODEOWNERS`.

| Language / file | How | What |
|---|---|---|
| Python | syntax tree (`ast`), calls resolved through the file's imports | `cryptography` (RSA/EC/DSA/DH keys, ECDH, X25519/X448, Ed25519, OAEP, PKCS#1 v1.5 encrypt vs. sign, MD5/SHA-1, 3DES/RC4), PyCryptodome (`RSA/ECC/DSA`, `PKCS1_OAEP`, signatures, DES/3DES/RC4), `paramiko` key classes, PyJWT / python-jose `algorithm(s)=`, `verify_signature: False`, `hashlib.md5/sha1` (with `usedforsecurity=False` and cache/checksum context noted), `ssl.PROTOCOL_TLSv1*` and `minimum_version` below 1.2; positive: liboqs `oqs.KeyEncapsulation/Signature`, pyca ML-KEM |
| JavaScript / TypeScript | line patterns | Node `crypto` (`generateKeyPair('rsa'\|'ec'\|...)`, `createECDH`, `createDiffieHellman`, `createSign`, `publicEncrypt`, `createHash('md5'\|'sha1')`, DES/RC4 ciphers), `tls` `minVersion`/`secureProtocol` below TLS 1.2, WebCrypto algorithm names, `jsonwebtoken` / `jose` algorithms (incl. `ECDH-ES`, `RSA-OAEP`, `'none'`, `UnsecuredJWT`); positive: ML-KEM / ML-DSA names |
| Go | imports and line patterns | `crypto/rsa`, `ecdsa`, `ed25519`, `dsa`, `elliptic`, `ecdh`, `x/crypto/curve25519`, `md5`, `sha1`, `des`, `rc4`; `rsa.EncryptOAEP` (key transport); `tls.Config` `MinVersion` below TLS 1.2 and `CurvePreferences` without the hybrid; golang-jwt signing methods; positive: `crypto/mlkem`, `tls.X25519MLKEM768`, CIRCL ML-KEM/ML-DSA |
| Java / Kotlin / Scala | line patterns | JCA with a literal algorithm: `KeyPairGenerator`/`KeyFactory` (RSA, EC, DSA, Ed25519, X25519, DH), `KeyAgreement` (ECDH, DH, XDH), `Signature` (`SHA256withRSA`, `SHA1withECDSA`: the SHA-1 is flagged too), `Cipher` (`RSA/...` = key transport, DES/3DES/RC4/Blowfish, `AES` alone or `AES/ECB`), `MessageDigest` MD5/SHA-1, `SSLContext.getInstance("TLSv1")`, `setEnabledProtocols` below TLS 1.2; Commons Codec/Spring `DigestUtils`, Guava `Hashing.md5/sha1`; BouncyCastle engines and generators; OkHttp `tlsVersions(TlsVersion.TLS_1_0)`; JWT: jjwt `SignatureAlgorithm`/`Jwts.SIG`, Nimbus `JWSAlgorithm`/`JWEAlgorithm`/`PlainJWT`, auth0 `Algorithm.RSA256(...)`/`none()`; positive: `KEM.getInstance("ML-KEM")`, ML-DSA, BouncyCastle ML-KEM/ML-DSA/SLH-DSA. Maven/Gradle `src/test/...` and `*Test.java`/`*Test.kt` are test code |
| Spring Boot / Tomcat / Jetty config | line patterns (`.properties`, `.yml`, `.xml`) | `server.ssl.enabled-protocols`, `sslEnabledProtocols`, `ssl.protocol` allowing SSLv3, TLS 1.0, TLS 1.1; `ciphers` with RC4/DES/NULL/EXPORT suites or static-RSA `TLS_RSA_WITH_*` suites |
| nginx / Apache | line patterns | `ssl_protocols` / `SSLProtocol` allowing SSLv3, TLS 1.0, TLS 1.1; weak `ssl_ciphers`; `ssl_ecdh_curve` with or without `X25519MLKEM768` |
| `sshd_config` / `ssh_config` | line patterns | `KexAlgorithms` without (or with) `mlkem768x25519` / `sntrup761x25519`, `HostKeyAlgorithms`, legacy `Ciphers` |
| Terraform | resource blocks | `google_compute_ssl_policy` (`min_tls_version`, `profile`), `aws_lb_listener` `ssl_policy` (old policies; `-PQ-` policies as positive), `aws_db_parameter_group` / `aws_rds_cluster_parameter_group` with `rds.force_ssl = 0` or `require_secure_transport = OFF`, `aws_kms_key` key spec and usage (RSA/ECC flagged, ML-DSA as positive), `aws_acm_certificate` `key_algorithm`, RDS `ca_cert_identifier`; `aws_s3_bucket` without any `aws:SecureTransport` deny in the repository (`HYG-CODE-S3-001`); S3 and DynamoDB listed as AES-256 at rest; `google_sql_database_instance` `ssl_mode` (or `require_ssl = false`, or not set: Cloud SQL's default allows unencrypted connections), `google_alloydb_instance` `ssl_mode`, `google_redis_instance` / `google_redis_cluster` without `transit_encryption_mode`, `google_kms_crypto_key` algorithm (RSA/EC flagged, ML-DSA as positive); Cloud Storage, Firestore, Spanner and Bigtable listed as AES-256 at rest |
| Dependencies | manifests and lockfiles: `requirements*.txt`, `pyproject.toml`, `Pipfile(.lock)`, `poetry.lock`, `uv.lock`, `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `go.mod`, `pom.xml`, `build.gradle(.kts)`, `libs.versions.toml`, `Cargo.toml/.lock` | every crypto library (pyca `cryptography`, PyCryptodome, PyJWT, `jose`, `node-forge`, `golang.org/x/crypto`, BouncyCastle, jjwt, Nimbus, `ring`, ...) in the inventory with what it offers, post-quantum ones (liboqs, CIRCL, `@noble/post-quantum`, `ml-kem`) marked green; findings only for libraries that are unmaintained or superseded (`pycrypto`, `ecdsa`, `crypto-js`, `dgrijalva/jwt-go`, `square/go-jose`, `bcprov-jdk15on`, `com.jcraft:jsch`), and for a `go.mod` below Go 1.24 (no hybrid ML-KEM in `crypto/tls` by default). A package declared in a manifest is reported there, one only in a lockfile is reported as possibly transitive. Not a CVE scanner |
| any text file | line patterns | committed PEM private keys (path and key type only, never the key); database connection strings with `sslmode=disable\|allow\|prefer`, `ssl-mode=DISABLED\|PREFERRED`, `useSSL=false` |

Evidence for each finding: repository, commit SHA, file:line, a redacted snippet
(at most 120 characters; passwords in URLs, secret-looking assignments, tokens
and long base64/hex strings are replaced), the detector id and a command to
reproduce it.

**Limitations.** Other languages (C#, PHP, Ruby, Swift, C/C++, Rust) only get the generic checks in the last row (Rust dependencies are read). Ruby, PHP and .NET manifests are not read. Detection is pattern-based: an algorithm chosen at runtime
(from a variable or config) is not seen, and there is no data-flow analysis.
A finding shows that code *can* use an algorithm, not what the key protects. In
a crypto library's own repository, most findings describe what the library
offers, not what anyone deploys. Hand-written protocol math (e.g. `pow(g, x, p)`)
is not detected. The reports repeat these limitations.

**Validation corpus.** `corpus/repos.txt` lists public repositories (JWT and SSH
libraries, post-quantum users, ordinary Flask/Django/Express/Go apps, Terraform
and nginx configs). `python scripts/run_corpus.py OUTDIR` scans them all and
writes one `SUMMARY.md` plus a JSON and Markdown report per repo.

## Risk model

| Quantum risk | Meaning | Example |
|---|---|---|
| high | Classical key exchange: recorded traffic is decryptable later | ECDHE without ML-KEM, RSA key transport |
| medium | Classical signatures/certificates: forgery needs a quantum computer at attack time | RSA/ECDSA certificates, SSH host keys, DNSSEC keys |
| low | Symmetric crypto and hashes: Grover only halves strength | AES-128/256, SHA-256, HMAC |
| none | Already post-quantum or hybrid, or a purely classical hygiene issue | X25519MLKEM768 |

Findings also carry a **severity** (critical/high/medium/low/info), which mixes in
classical hygiene: deprecated TLS versions, missing forward secrecy, missing
DNSSEC, certificate problems.

| Rule | Severity | Quantum risk |
|---|---|---|
| `PQC-TLS-KEX-001` TLS key exchange classical only | high | high |
| `PQC-SSH-KEX-001` SSH offers no PQ hybrid key exchange | high | high |
| `PQC-CERT-001` classical certificate | low | medium |
| `PQC-SSH-HOSTKEY-001` classical SSH host keys | low | medium |
| `PQC-DNS-001` DNSSEC signs with classical algorithms | info | medium |
| `PQC-SYM-001` default cipher uses a 128-bit key | info | low |
| `HYG-TLS-001` / `002` TLS 1.0 / 1.1 accepted | high / medium | high |
| `HYG-TLS-003` TLS 1.2 static RSA key exchange accepted | high | high |
| `HYG-TLS-004` TLS 1.3 not negotiated | medium | high |
| `HYG-CERT-001/002/003` expiring, unverifiable, or small RSA certificate | medium-high | none/medium |
| `HYG-SSH-001/002` weak SSH key exchange, `ssh-rsa` signatures | medium / low | high / medium |
| `HYG-DNS-001` DNSSEC not enabled or chain incomplete | medium | none |

Code rules (`shorcheck code`), one finding per rule and file:

| Rule | Severity | Quantum risk |
|---|---|---|
| `PQC-CODE-KEX-001` classical key agreement / key transport (RSA encryption, ECDH, DH, X25519) | high (low when the same file also uses ML-KEM: probably a hybrid) | high |
| `PQC-CODE-SIG-001` classical signatures and keys (RSA, ECDSA, EdDSA, DSA) | low | medium |
| `PQC-CODE-PQ-001` post-quantum algorithm in use | info | none |
| `HYG-CODE-HASH-001` MD5 / SHA-1 | medium (low when likely non-security) | low |
| `HYG-CODE-TLS-001` TLS below 1.2 allowed | high | high |
| `HYG-CODE-JWT-001` JWT `alg: none` or signature verification disabled | high | none |
| `HYG-CODE-CIPHER-001` DES / 3DES / RC4 / Blowfish | medium | low |
| `HYG-CODE-DB-001` database TLS disabled or optional | medium | none |
| `HYG-SECRET-001` private key committed | high (low in docs/examples) | medium for RSA/EC/DSA keys, else none |

## Output

The Markdown report has a summary table per endpoint, the findings (severity,
quantum risk, owner, recommendation) and an evidence section per asset with the
raw result and a reproduce command. The JSON output is the serialised data model
(`Asset → CryptoUse → Evidence`, `Owner`, `Finding`); it is the
source of the other formats. Code scans can also be written as SARIF 2.1.0
(`--format sarif`) for GitHub code scanning and other SARIF viewers.

### HTML report

The default output (every command) is one self-contained page. A project scan leads
with **What was checked**: code, dependencies, live endpoints, AWS and Google Cloud,
each done, skipped (with the reason) or failed. Then headline numbers,
findings by quantum risk and by severity, top algorithms or issues, findings by source, the
endpoint and cloud TLS-policy tables, and a findings list with severity,
quantum-risk and source filters, search and expandable evidence (redacted snippet and reproduce command).
When nothing is found it says so plainly, and the inventory explains why each
use it saw is not a finding (for example `usedforsecurity=False`, or HMAC). With
`--baseline` it leads with new, worse and fixed counts and can filter to new
findings only. The page makes no network requests (styles, script and data are
inline, behind a strict Content-Security-Policy), so it opens from disk and can be
attached to a ticket. It carries the same redacted metadata as the Markdown report.

### CBOM (CycloneDX 1.6)

`--format cbom` (for `code`, `scan` and `gcp`) writes a CycloneDX 1.6
cryptography bill of materials, the format CBOM tools such as CBOMkit and
Dependency-Track read:

- every distinct algorithm is one `cryptographic-asset` component with its
  primitive (`kem`, `signature`, `key-agree`, `pke`, `hash`, ...), parameter set,
  curve, padding and NIST quantum security level where known; every place it was
  seen is an `evidence.occurrences` entry (file and line, or `tls://host:port`);
- TLS, SSH and DNSSEC endpoints are `protocol` components with version, cipher
  suites and references to their algorithms; certificates are `certificate`
  components linked to their signature algorithm and a `public-key` component;
- TLS versions and TLS/SSH settings found in code and config (policies, group
  lists) are `protocol` components; committed private keys are `private-key`
  components with the path and key type only, never the key;
- the scanned repository is the BOM's `metadata.component` (an `application`),
  endpoints are `services`, and `dependencies` link them to the crypto they use;
- shorcheck's own facts are `properties`: `shorcheck:quantum-risk` (worst seen),
  `shorcheck:detected-as` (the detector's label) and `shorcheck:test-code-only`.

Findings are not part of the CBOM (they are in the JSON and SARIF outputs), and
test code is left out unless `--include-tests` is given.

## Development

```bash
pytest                    # unit tests, no network
pytest --run-network      # also probe public hosts and compare with OpenSSL >= 3.5
ruff check . && ruff format --check .
```

Network tests compare the post-quantum result with
`openssl s_client -groups X25519MLKEM768`; point `SHORCHECK_OPENSSL` at an OpenSSL
3.5+ binary if it is not at `/opt/homebrew/opt/openssl@3/bin/openssl`.

Code layout: `tls_wire.py` (the TLS byte format, commented for readers new to it),
`probes/` (network checks), `inventory.py` (evidence → assets), `rules.py`
(assets → findings), `report.py`, `cli.py`. The code scanner lives in
`codescan/`: `source.py` (checkout, file walk, test tagging, CODEOWNERS),
`python_detector.py`, `regex_detectors.py`, `redact.py`, `rules.py` (rule texts)
and `__init__.py` (hits → assets → findings).

Only probe systems you are authorised to test.

## License

Apache-2.0. See [LICENSE](LICENSE).

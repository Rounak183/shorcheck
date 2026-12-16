# shorcheck: a hands-on walkthrough

About 30 minutes. Each step has a command to run, what you should see, and what to
look at. You only need one command:

> **`shorcheck <project>`** checks the project's code, its dependencies, the
> hostnames it serves and the cloud account it deploys to. It saves one HTML report,
> `shorcheck-<name>.html`, in the folder you run it from and opens it in your browser.

## 0. The idea in one minute

A quantum computer big enough to run Shor's algorithm breaks RSA, Diffie-Hellman
and elliptic curves (ECDH, ECDSA, Ed25519). AES, SHA-2 and HMAC survive. So the
work is: **find every place we use the breakable kind, and know who can change it.**

Most application code never calls RSA itself, but every request it serves still runs
a key exchange somewhere, usually at the load balancer. That is why one scan covers
four places:

| Part | What it reads | How |
|---|---|---|
| **Code** | crypto calls in source and config | files read as text, never run |
| **Dependencies** | crypto libraries in `requirements.txt`, `package.json`, `go.mod`, `pom.xml`, lockfiles… | manifests read as text, nothing installed |
| **Live endpoints** | the hostnames the project serves (from its Ingress, Terraform, nginx… files) | one TLS hello per host, never logs in; **asks first** |
| **AWS / Google Cloud** | load balancer TLS policies, certificates, KMS keys… | read-only API calls; **asks for the profile / project** |

Every finding has **two scores**, and they mean different things:

- **Quantum risk** (`high` / `medium` / `low` / `none`): how exposed it is to a future quantum computer.
  - `high` = key exchange (RSA, ECDH): traffic recorded *today* can be decrypted later ("harvest now, decrypt later"). Urgent.
  - `medium` = signatures and certificates: an attacker needs the quantum computer at attack time, so there is time to plan.
  - `low` = symmetric crypto and hashes. `none` = already post-quantum (e.g. X25519MLKEM768).
- **Severity** (`critical` … `info`): how urgently to act, counting classical weaknesses too (TLS 1.0, MD5, a private key committed to git, an unmaintained crypto library).

## 1. Install and set up a folder

```bash
brew install pipx && pipx ensurepath      # once; then open a new terminal tab
pipx install "shorcheck[gcp,aws]"         # the extras add Google Cloud and AWS support
shorcheck --version                       # shorcheck 0.14.1
```

Already installed? `pipx install --force "shorcheck[gcp,aws]==0.14.1" --pip-args="--no-cache-dir"`
(the `--no-cache-dir` stops pip from using a stale package list right after a release).

Make a folder for the reports and work from there:

```bash
mkdir -p ~/Desktop/shorcheck-try && cd ~/Desktop/shorcheck-try
```

Every report below lands in `~/Desktop/shorcheck-try`, because that is where you run
the commands. (Running `shorcheck .` inside a repo works too, but then the report is
saved in the repo: delete it or add `shorcheck-*.html` to `.gitignore`. shorcheck
never scans its own reports.)

**What to scan.** Your own repos, public ones, internal Multiverse product code.
Everything runs on your machine and nothing is uploaded. Reports about company or
client code stay internal: don't post them. Only point the cloud scans at accounts
we own.

## 2. A whole project, all four parts (5 minutes)

Make a small demo project that has a bit of everything: code, dependencies, a
Kubernetes Ingress and Terraform for AWS. (The Ingress uses `cloudflare.com` as a
stand-in for "our" hostname, so there is a real endpoint to check.)

```bash
mkdir -p shop/k8s shop/infra
printf 'import hashlib\ndigest = hashlib.md5(b"x").hexdigest()\n' > shop/app.py
printf 'cryptography==42.0.5\npycrypto==2.6.1\nboto3>=1.34\n' > shop/requirements.txt
cat > shop/k8s/ingress.yaml <<'EOF'
apiVersion: networking.k8s.io/v1
kind: Ingress
spec:
  rules:
    - host: cloudflare.com
EOF
printf 'provider "aws" {\n  region = "eu-west-1"\n}\n' > shop/infra/main.tf
shorcheck shop
```

shorcheck scans the code and dependencies, then asks two questions:

```
shorcheck: code: 2 findings in 4 files (3 dependencies)
shorcheck: this project serves cloudflare.com (from k8s/ingress.yaml)
Check their live TLS now (one handshake each)? [Y/n]        ← Enter
shorcheck: endpoints: 5 findings on 1 host
shorcheck: this project uses AWS (infra/main.tf, boto3 (dependency))
AWS profile to scan, read-only (Enter to skip):             ← Enter (or shorcheck-test, see step 7)
wrote ~/Desktop/shorcheck-try/shorcheck-shop.html: 7 findings
```

On the page (`shorcheck-shop.html`):

- **What was checked**, the first row of cards: Code ✓, Dependencies ✓, Live
  endpoints ✓, AWS skipped ("no profile given"), Google Cloud skipped ("no sign of
  Google Cloud in the repo"). This row is how you tell "nothing found" from "not
  looked at".
- **7 findings**, each tagged with where it comes from (use the **Source** buttons):
  - Code: **MD5** in `app.py`.
  - Dependencies: **pycrypto**, unmaintained since 2013: "Crypto dependency to
    replace". `cryptography` is not a finding: it is listed in the **Inventory** with
    what it offers (RSA, ECDSA, X25519…), and the code scan shows where it is called.
  - Live endpoints: cloudflare.com offers the post-quantum hybrid (✓ in **Endpoints
    at a glance**) but still accepts TLS 1.0/1.1 and static RSA key exchange for old
    clients (`high`), and its certificate is classical ECDSA (`medium`: nobody can
    fix that yet, post-quantum certificates are not in browsers).
- **Click a finding**: it shows the file and line (or the endpoint), a short redacted
  snippet, the owner, and a `reproduce` command you can paste to check it by hand.

## 3. Real repos (5 minutes)

A public repo, straight from GitHub (shallow clone into a temp folder, deleted after):

```bash
shorcheck https://github.com/FiloSottile/age
```

`age` is an encryption tool, so it is full of crypto: 17 findings (X25519, RSA for
SSH keys, …), 9 of them outside test code. It names no hostnames or cloud, so there
are no questions; the cards say so. On the page:

- the **charts**: findings by quantum risk and severity, top issues, by source;
- **Dependencies**: `golang.org/x/crypto` and the Go version, which matters for TLS:
  Go 1.24 and later offer the hybrid post-quantum key exchange by default, older Go
  does not (a `go.mod` below 1.24 is a finding);
- **test code** findings are hidden and not counted; click **include test code**;
- the **Limitations** at the bottom: it is pattern-based, so it sees
  `rsa.generate_private_key(...)` but not an algorithm chosen at runtime.

Now one of ours:

```bash
shorcheck ~/Desktop/path/to/your/repo
```

If the repo has deployment config, shorcheck lists the hostnames it found and asks
before checking them; if it deploys to AWS or Google Cloud, it asks for the profile
or project (Enter skips). Run it **from the project's own folder**: run from the
shorcheck repo, it scans shorcheck itself (it says so). Check a few findings by
hand: are they real? Anything obviously missed?

**Several AWS accounts.** A project often lives in more than one account: one it is
deployed to, one for development data, a separate one for production. Answer the
profile question with all of them, separated by commas (`deploy, data`), or pass
`--aws-profile` once per account. You get one report: one "What was checked" row
per account, and every AWS finding is labelled with its profile. A profile name
must be one that `aws configure list-profiles` shows; to add an account, run
`aws configure sso` once and give the profile a short name.

**Languages.** Python is parsed properly; JavaScript/TypeScript, Go, Java, Kotlin and
Scala (plus Spring/Tomcat TLS settings) are matched line by line. Dependencies are
read for Python, Node, Go, Maven/Gradle and Rust. Other languages (C#, PHP, Ruby,
Swift, C/C++) only get the generic checks (committed private keys, database TLS
settings, server config). The header shows how many files were read.

**A green "No findings" card is a real result** for what was checked: typical for
web apps that sign JWTs with HS256 (HMAC: quantum-safe) and leave TLS to a load
balancer. Look at the **What was checked** cards before calling it clean: if Live
endpoints or AWS say *skipped*, the transport side was not looked at. Re-run with
the hostname (`--host api.example.com`) or the profile.

**More repos.** One page per repo; `--code-only` skips the questions:

```bash
for r in paramiko/paramiko square/okhttp jwtk/jjwt panva/jose golang-jwt/jwt auth0/java-jwt jpadilla/pyjwt; do
  shorcheck https://github.com/$r --code-only --no-open
done
open shorcheck-*.html
```

## 4. Without questions: CI and scripts (2 minutes)

shorcheck only asks when it runs in a terminal. In CI, or with the answers as
options, it runs straight through:

```bash
shorcheck shop -y                               # check the hostnames it finds, no asking
shorcheck shop --host api.example.com           # plus a hostname the repo does not name
shorcheck shop --aws-profile shorcheck-test --aws-region eu-west-1
shorcheck shop --gcp-project shorcheck-sandbox
shorcheck shop --code-only                      # code and dependencies only: no network
```

Without a terminal and without those options, the endpoint and cloud parts are
skipped and the report says why ("not asked (no terminal): pass --yes or --host").

## 5. Diff mode: the CI story (5 minutes)

Make a tiny repo and save a baseline (the `.json` extension picks the format):

```bash
mkdir -p ~/Desktop/shorcheck-try/demo && cd ~/Desktop/shorcheck-try/demo && git init -q
cat > app.py <<'EOF'
from cryptography.hazmat.primitives.asymmetric import rsa
import hashlib
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
digest = hashlib.md5(b"x").hexdigest()
EOF
shorcheck . --out ../baseline.json
```

Change the code (add a line at the top, remove MD5, add an EC key) and compare:

```bash
cat > app.py <<'EOF'
# moved everything down one line
from cryptography.hazmat.primitives.asymmetric import rsa, ec
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
other = ec.generate_private_key(ec.SECP256R1())
EOF
shorcheck . --baseline ../baseline.json --fail-on low; echo "exit code: $?"
```

Expect `0 new, 1 worse, 0 unchanged, 1 fixed` in the terminal and exit code 1, and
the page (`demo/shorcheck-demo.html`, saved here because you ran it here) opens
leading with the same numbers: **1 new or worse** (the RSA/EC signature finding
gained a line: the EC key, tagged **worse**) and **1 fixed** (MD5, under "Fixed since
the baseline"). Click **only new or worse** to see just what this change introduced.
The RSA line moved but is not "new": matching ignores line numbers.

Run it again with `--fail-on high`: exit code 0, because nothing new is that severe.
Then go back: `cd ~/Desktop/shorcheck-try`.

## 6. Other formats (2 minutes)

HTML is the default. For anything else, name the file and the extension picks the
format:

```bash
shorcheck shop --code-only --out shop.md          # Markdown, for a wiki or a ticket
shorcheck shop --code-only --out shop.sarif       # GitHub code scanning (code findings)
shorcheck shop --code-only --out shop.cdx.json    # CycloneDX 1.6 CBOM
shorcheck shop --code-only --out shop.json        # the full data model
```

(In `shop`, the Terraform creates no S3 bucket. In a repo whose Terraform does, and
where no bucket policy refuses non-TLS requests, that is a finding too:
`HYG-CODE-S3-001`, settled by the live `shorcheck aws` scan.)

- **SARIF** is what GitHub code scanning reads (Security tab, PR annotations).
- **CBOM** is CycloneDX 1.6, the emerging "cryptography bill of materials" standard:
  algorithms, keys, protocols, and the crypto libraries with their package URLs.
- **JSON** is the full data model; every other format is built from it.

`--no-open` writes the HTML without opening it (CI sets that automatically).

## 7. The cloud parts on their own (optional, 10 minutes)

The project scan asks for these; you can also run them directly.

**Google Cloud.** Uses your own login (`gcloud auth application-default login`),
read-only:

```bash
shorcheck gcp --project shorcheck-sandbox
```

The sandbox is empty now (0 findings). On a real project it reads load balancers and
certificates, Cloud SQL and AlloyDB (are unencrypted connections allowed?),
Memorystore for Redis (is in-transit encryption on?), Cloud KMS keys, and the
buckets and databases (Cloud Storage, Firestore, Spanner, Bigtable: AES-256 at rest,
Google's or your key). It also tests the TLS of the Google endpoints those services
are reached through: in December 2026 they all offered the post-quantum hybrid.

To scan a project you don't own (a client's), ask its admin to grant the read-only
role in `deploy/gcp/shorcheck-reader-role.yaml` to your account, then
`shorcheck gcp --project THEIR-PROJECT`. The scan only reads configuration.

**AWS.** Uses the `shorcheck-test` profile (the internal dev legacy account).
Read-only: the client refuses anything but Describe/List/Get calls. If the login
has expired, run `aws sso login --profile shorcheck-test` first.

```bash
shorcheck aws --profile shorcheck-test --region eu-west-1
```

Look at the **Cloud TLS policies** table: min TLS and post-quantum key exchange per
policy is the quick answer to "which of our public endpoints are quantum-safe
today?". Then the data side:

- **S3**: every bucket, whether its policy refuses requests without TLS (a bucket
  without that Deny is a finding, with the policy statement to add), the minimum TLS
  it requires, and its encryption at rest (AES-256: fine).
- **DynamoDB**: every table and its encryption at rest (AES-256: fine).
- **RDS**: whether each database forces TLS, and which CA signs its certificate.
- **AWS service endpoints**: shorcheck tests the S3 and DynamoDB endpoints your
  buckets and tables live behind (`s3.eu-west-1.amazonaws.com`, …). In `eu-west-1`
  both already offer the post-quantum hybrid, so traffic to them is post-quantum
  when the client also offers it (OpenSSL 3.5+ for Python and Node, Go 1.24+).
  Findings on these endpoints belong to AWS (owner "AWS", low severity): you
  can't change them, only your clients.

 In this account you should see three CloudFront distributions (all
post-quantum, one allowing TLS 1.0 because it uses the default certificate), two
S3 website origins reached over plain HTTP, RDS with TLS enforced, and old RSA EC2
key pairs. 7 regions are skipped because the organization's SCP denies them, and
IAM is permission-denied (the PowerUser role cannot read IAM): both expected.

Then confirm one result live, the way an auditor would:

```bash
shorcheck desafioalia.multiverseapp.ai --no-dns
```

On AWS, post-quantum key exchange on load balancers is a setting (the
`...-PQ-2025-09` security policies), so accounts with ALBs will usually show **no**
there until someone switches the policy. These results are internal: keep them out
of the announcement unless the account's owner agrees.

## 8. GitHub Action (optional, 10 minutes)

In any repo of yours, add `.github/workflows/shorcheck.yml`:

```yaml
name: shorcheck
on: [push, pull_request]
jobs:
  crypto:
    runs-on: ubuntu-latest
    permissions: { contents: read, security-events: write }
    steps:
      - uses: actions/checkout@v4
      - uses: Rounak183/shorcheck@v0.14.1
        with:
          fail-on: high
          baseline-ref: ${{ github.event.pull_request.base.sha }}
          upload: "false"   # set to "true" on public repos / with GitHub Advanced Security
```

The Action runs the code and dependency scan. The run page gets the report as its
summary; in a pull request, only findings that the PR adds can fail the job.

## Every option

`shorcheck . --help` lists the project options. The subcommands run one part with
every option: `shorcheck code --help`, `shorcheck scan --help` (endpoints, e.g.
`shorcheck scan example.com:8443 --ssh host`), `shorcheck gcp --help`,
`shorcheck aws --help`.

## Questions worth answering while you test

Write these down; they decide what to show in the announcement:

1. Which finding surprised you most?
2. Any false positives? (a finding that isn't real crypto use)
3. Anything you expected it to find and it didn't?
4. Did it find the hostnames and cloud your repos actually use?
5. Is the HTML report clear for someone who has never seen shorcheck?

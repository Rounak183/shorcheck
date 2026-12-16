# shorcheck: a hands-on walkthrough

About 30–45 minutes. Each step has a command to run, what you should see, and
what to look at. Run everything from an empty folder, e.g. `~/shorcheck-try`.

## 0. The idea in one minute

A quantum computer big enough to run Shor's algorithm breaks RSA, Diffie-Hellman
and elliptic curves (ECDH, ECDSA, Ed25519). AES, SHA-2 and HMAC survive. So the
work is: **find every place we use the breakable kind, and know who can change it.**

shorcheck builds that inventory from three places:

| Command | Looks at | How |
|---|---|---|
| `shorcheck code` | source code and config | reads files as text, never runs them |
| `shorcheck scan` | live TLS and SSH endpoints | sends a hello, reads the answer, never logs in |
| `shorcheck gcp` | Google Cloud configuration | read-only API calls (GET only) |
| `shorcheck aws` | AWS configuration | read-only API calls (Describe/List/Get only) |

Everything lands in one data model:

```
Asset (an endpoint, file, key, certificate, database...)
  ├── Owner        who can actually change it (a team, or a provider like Google)
  ├── CryptoUse    one algorithm in use, its purpose and quantum risk
  └── Evidence     what was checked, when, the raw result, and a command to re-check by hand
Finding            a problem on an asset, always with its evidence
```

Every finding has **two scores**, and they mean different things:

- **Quantum risk** (`high` / `medium` / `low` / `none`): how exposed it is to a future quantum computer.
  - `high` = key exchange (RSA, ECDH): traffic recorded *today* can be decrypted later ("harvest now, decrypt later"). Urgent.
  - `medium` = signatures and certificates: an attacker needs the quantum computer at attack time, so there is time to plan.
  - `low` = symmetric crypto and hashes. `none` = already post-quantum (e.g. X25519MLKEM768).
- **Severity** (`critical` … `info`): how urgently to act, counting classical weaknesses too (TLS 1.0, MD5, a private key committed to git).

## 1. Install

shorcheck is a command-line tool: install it once, then point it at whatever you
want to scan (a hostname, a folder, a GitHub URL, a cloud account). It does not
need to live inside the repo you scan.

**Option A: install directly (recommended).** `pipx` puts a `shorcheck` command on
your PATH that works from any folder, and keeps its dependencies in their own
environment for you:

```bash
brew install pipx && pipx ensurepath      # once; then open a new terminal tab
pipx install "shorcheck[gcp,aws]"         # the extras add Google Cloud and AWS support
shorcheck --version                       # shorcheck 0.9.1
```

Later: `pipx upgrade shorcheck`. With `uv`, `uv tool install "shorcheck[gcp,aws]"`
does the same. (A plain `pip install` into the system Python usually fails on
macOS with "externally-managed-environment"; that is what pipx avoids.)

**Option B: a virtual environment**, if you prefer to manage it yourself:

```bash
python3 -m venv ~/shorcheck-try/.venv && source ~/shorcheck-try/.venv/bin/activate
pip install "shorcheck[gcp,aws]"
shorcheck --version
```

**What to scan.** Your own repos, public ones, or internal Multiverse product
code. Never client code (anything under `~/Desktop/multiverse/`). Everything runs
locally and nothing is uploaded, but results of a company repo stay internal:
write reports outside the repo, and don't post them.

## 2. Live endpoints (2 minutes)

```bash
shorcheck scan cloudflare.com google.com --ssh github.com --out endpoints.md
```

Open `endpoints.md`. Things to notice:

- **Summary table**: all three already support a post-quantum hybrid key exchange
  (`X25519MLKEM768` for TLS, `mlkem768x25519-sha256` for SSH). That's the good news.
- **But** they still accept TLS 1.0/1.1 and static RSA key exchange for old clients.
  Those are `high` because a client that negotiates them gets no quantum (or even
  forward-secrecy) protection.
- **Certificates** are classical ECDSA: `medium` quantum risk. Nobody can fix that
  yet (post-quantum certificates are not in browsers), so it is `low` severity.
- **Evidence section**: every check has a `Reproduce` line, an `openssl` or `ssh`
  command you can paste to confirm it by hand. Try one.

Now the same scan as a page you'd actually show someone:

```bash
shorcheck scan cloudflare.com google.com --ssh github.com --format html --out endpoints.html
open endpoints.html
```

It is a plain file, not a hosted site: `open` shows it in your browser (or
double-click it in Finder, or drop it into Slack). No server, no login, no network
requests. Look at the **Endpoints at a glance** table (✓/✗ per check), then click any
finding to see its evidence and reproduce command. One run writes one format, so
run the command again with a different `--format` / `--out` if you want both.

Try your own domain or a staging host you're allowed to scan, with `--owner my-team`.

## 3. Code (5 minutes)

Scan a public repo straight from GitHub (shallow clone into a temp folder, deleted after):

```bash
shorcheck code https://github.com/FiloSottile/age --format html --out age.html
open age.html
```

`age` is an encryption tool, so it is full of crypto: expect ~17 findings
(X25519, RSA for SSH keys, …). On the page, look at:

- the **charts** at the top: findings by quantum risk and severity, which
  **algorithms** were found and which **files** have the most;
- the **Findings** list: click a finding to see the **file and lines**, a short
  redacted snippet, the owner (from `CODEOWNERS` if the repo has one) and a command
  to check it by hand. Use the severity / quantum-risk chips and the search box to
  narrow it down;
- **test code** findings are hidden and not counted; click **include test code** to
  show them (or pass `--include-tests` to count them in the numbers too);
- the **Limitations** at the bottom: it is pattern-based, so it sees
  `rsa.generate_private_key(...)` but not an algorithm chosen at runtime from a
  config variable.

Now scan something of yours (a local folder works the same):

```bash
shorcheck code ~/path/to/some/repo --format html --out ~/shorcheck-try/mine.html
open ~/shorcheck-try/mine.html
```

(Writing the report outside the repo keeps it out of git; for company code, keep it
internal.) Check a few findings by hand: are they real? Anything obviously missed?
Those are the most useful things to write down.

**Languages.** Python is parsed properly; JavaScript/TypeScript, Go, Java, Kotlin and
Scala (plus Spring/Tomcat TLS settings in `.properties`/`.yml`/`.xml`) are matched
line by line. Other languages (C#, PHP, Ruby, Swift, C/C++, Rust) only get the
generic checks (committed private keys, database TLS settings, server config).
The page header shows how many files of each language were read.

**A green "No findings" card is a real result**, not a failure: the code has no
quantum-breakable or weak crypto of its own. Typical for web apps that sign JWTs
with HS256 (HMAC: quantum-safe) and leave TLS to a load balancer. The inventory
still lists what it saw and why each item is not a finding, and the card says what
a code scan cannot see (TLS at the ingress, dependencies): check those with
`shorcheck scan` on the deployed endpoints.

**Many repos at once.** From a shorcheck checkout,
`python scripts/run_corpus.py ~/Desktop/shorcheck-try/corpus` scans every repo in
`corpus/repos.txt` (public JWT/SSH/TLS libraries, ordinary apps, configs) and writes
a `SUMMARY.md` plus an `.html` report per repo. Or loop over your own list:

```bash
for r in paramiko/paramiko square/okhttp jwtk/jjwt panva/jose golang-jwt/jwt; do
  shorcheck code https://github.com/$r --format html --out ~/Desktop/shorcheck-try/${r//\//_}.html
done
```

## 4. Diff mode: the CI story (5 minutes)

Make a tiny repo and a baseline:

```bash
mkdir demo && cd demo && git init -q
cat > app.py <<'EOF'
from cryptography.hazmat.primitives.asymmetric import rsa
import hashlib
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
digest = hashlib.md5(b"x").hexdigest()
EOF
shorcheck code . --format json --out ../baseline.json
```

Change the code: add a line at the top, remove MD5, add an EC key:

```bash
cat > app.py <<'EOF'
# moved everything down one line
from cryptography.hazmat.primitives.asymmetric import rsa, ec
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
other = ec.generate_private_key(ec.SECP256R1())
EOF
shorcheck code . --baseline ../baseline.json --fail-on low --format html --out ../diff.html; echo "exit code: $?"
cd ..
open diff.html
```

Expect `0 new, 1 worse, 0 unchanged, 1 fixed` in the terminal and exit code 1. The
page leads with the same numbers: **1 new or worse** (the RSA/EC signature finding
gained a line: the EC key, tagged **worse**) and **1 fixed** (MD5, listed under
"Fixed since the baseline"). Click **only new or worse** to see just what this change
introduced. The RSA line moved but is not "new": matching ignores line numbers.
(`--out ../diff.md` without `--format html` gives the same as Markdown, with a
"Changes since the baseline" section.)

Run it again with `--fail-on high`: exit code 0, because nothing new is that severe.

## 5. The other formats (3 minutes)

You have already used `md` (the default) and `html`. Both work for every command
(`scan`, `code`, `gcp`, `aws`). The rest are for machines:

```bash
shorcheck code https://github.com/FiloSottile/age --format sarif --out age.sarif
shorcheck code https://github.com/FiloSottile/age --format cbom --out age.cdx.json
shorcheck scan cloudflare.com --format json --out cf.json
```

- **SARIF** is what GitHub code scanning reads (Security tab, PR annotations).
- **CBOM** is CycloneDX 1.6, the emerging standard "cryptography bill of materials"
  that compliance and asset-management tools import. Paste it into
  https://cyclonedx.github.io/cyclonedx-web-tool/ or just skim the `components`.
- **HTML** is for people: share the file instead of a README-style report.
- **JSON** is the full data model; every other format is built from it.

## 6. Google Cloud (optional, 5 minutes)

Uses your own login (`gcloud auth application-default login`), read-only:

```bash
shorcheck gcp --project shorcheck-sandbox --out gcp.md
```

The sandbox is empty now (0 findings). The **Coverage** table is still worth
reading: it shows each collector and whether it had permission. For a real
project, `deploy/gcp/shorcheck-reader-role.yaml` in the repo is the minimal
read-only role to give it.

## 6b. AWS (optional, 5 minutes)

Uses the `shorcheck-test` profile you set up (the internal dev legacy account).
Read-only: the client refuses anything but Describe/List/Get calls. If the login
has expired, run `aws sso login --profile shorcheck-test` first.

```bash
shorcheck aws --profile shorcheck-test --region eu-west-1 --out aws.md
```

Look at the **Load balancer frontends** table: the "Min TLS / PQ key exchange"
column is the quick answer to "which of our public endpoints are quantum-safe
today?". In this account you should see three CloudFront distributions (all
post-quantum, one allowing TLS 1.0 because it uses the default certificate), two
S3 website origins reached over plain HTTP, RDS with TLS enforced, and old RSA
EC2 key pairs. The Coverage table shows 7 regions skipped because the
organization's SCP denies them, and IAM as permission-denied (the PowerUser role
cannot read IAM): both expected.

Then confirm one result live, the way an auditor would:

```bash
shorcheck scan desafioalia.multiverseapp.ai --no-dns
```

On AWS, post-quantum key exchange on load balancers is a setting (the
`...-PQ-2025-09` security policies), so accounts with ALBs will usually show
**no** there until someone switches the policy.

These results are internal: keep them out of the announcement unless the
account's owner agrees.

## 7. GitHub Action (optional, 10 minutes)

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
      - uses: Rounak183/shorcheck@v0.9.1
        with:
          fail-on: high
          baseline-ref: ${{ github.event.pull_request.base.sha }}
          upload: "false"   # set to "true" on public repos / with GitHub Advanced Security
```

The run page gets the Markdown report as its summary. In a pull request, only
findings that the PR adds can fail the job.

## Questions worth answering while you test

Write these down; they decide what to show in the announcement:

1. Which finding surprised you most?
2. Any false positives? (a finding that isn't real crypto use)
3. Anything you expected it to find and it didn't?
4. Is the Markdown report readable for someone who has never seen it?

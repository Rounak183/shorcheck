# shorcheck: a hands-on walkthrough

About 30 minutes. Each step has a command to run, what you should see, and what to
look at. One rule covers every command:

> **`shorcheck <what to scan>`** saves an HTML report as `shorcheck-<name>.html` in
> the folder you run it from, and opens it in your browser.

## 0. The idea in one minute

A quantum computer big enough to run Shor's algorithm breaks RSA, Diffie-Hellman
and elliptic curves (ECDH, ECDSA, Ed25519). AES, SHA-2 and HMAC survive. So the
work is: **find every place we use the breakable kind, and know who can change it.**

shorcheck works out what you gave it:

| You give it | It scans | How |
|---|---|---|
| a folder or a GitHub URL | source code and config | reads files as text, never runs them |
| a hostname (`example.com`) | the live TLS endpoint | sends a hello, reads the answer, never logs in |
| `ssh://host` | the live SSH endpoint | reads the algorithms the server offers, never logs in |
| `gcp --project …` / `aws --profile …` | cloud configuration | read-only API calls only |

Every finding has **two scores**, and they mean different things:

- **Quantum risk** (`high` / `medium` / `low` / `none`): how exposed it is to a future quantum computer.
  - `high` = key exchange (RSA, ECDH): traffic recorded *today* can be decrypted later ("harvest now, decrypt later"). Urgent.
  - `medium` = signatures and certificates: an attacker needs the quantum computer at attack time, so there is time to plan.
  - `low` = symmetric crypto and hashes. `none` = already post-quantum (e.g. X25519MLKEM768).
- **Severity** (`critical` … `info`): how urgently to act, counting classical weaknesses too (TLS 1.0, MD5, a private key committed to git).

## 1. Install and set up a folder

```bash
brew install pipx && pipx ensurepath      # once; then open a new terminal tab
pipx install "shorcheck[gcp,aws]"         # the extras add Google Cloud and AWS support
shorcheck --version                       # shorcheck 0.10.0
```

Later: `pipx upgrade shorcheck`. (A plain `pip install` into the system Python
usually fails on macOS with "externally-managed-environment"; pipx avoids that.
With `uv`: `uv tool install "shorcheck[gcp,aws]"`.)

Make a folder for the reports and work from there:

```bash
mkdir -p ~/Desktop/shorcheck-try && cd ~/Desktop/shorcheck-try
```

Every report below lands in `~/Desktop/shorcheck-try`.

**What to scan.** Your own repos, public ones, internal Multiverse product code.
Everything runs on your machine and nothing is uploaded. Reports about company or
client code stay internal: don't post them.

## 2. Live endpoints (2 minutes)

```bash
shorcheck cloudflare.com google.com ssh://github.com
```

The page opens (`shorcheck-cloudflare.com-and-2-more.html`). Things to notice:

- **Endpoints at a glance**: all three already offer a post-quantum hybrid key
  exchange (`X25519MLKEM768` for TLS, `mlkem768x25519-sha256` for SSH). Good news.
- **But** they still accept TLS 1.0/1.1 and static RSA key exchange for old clients
  (✗ in the table). Those are `high`: a client that negotiates them gets no quantum
  (or even forward-secrecy) protection.
- **Certificates** are classical ECDSA: `medium` quantum risk. Nobody can fix that
  yet (post-quantum certificates are not in browsers), so it is `low` severity.
- **Click a finding**: every check shows its evidence and a `reproduce` command
  (`openssl` or `ssh`) you can paste to confirm it by hand. Try one.

Try your own domain or a staging host you're allowed to scan, with `--owner my-team`.

## 3. Code (5 minutes)

A public repo, straight from GitHub (shallow clone into a temp folder, deleted after):

```bash
shorcheck https://github.com/FiloSottile/age
```

`age` is an encryption tool, so it is full of crypto: expect ~17 findings
(X25519, RSA for SSH keys, …), 9 of them outside test code. On the page:

- the **charts** at the top: findings by quantum risk and severity, which
  **algorithms** were found and which **files** have the most;
- the **Findings** list: click a finding for the **file and lines**, a short
  redacted snippet, the owner (from `CODEOWNERS` if the repo has one) and a command
  to check it by hand. Use the severity / quantum-risk buttons and the search box;
- **test code** findings are hidden and not counted; click **include test code** to
  show them;
- the **Limitations** at the bottom: it is pattern-based, so it sees
  `rsa.generate_private_key(...)` but not an algorithm chosen at runtime from a
  config variable.

A local folder works the same way:

```bash
shorcheck ~/Desktop/path/to/your/repo
```

The report still lands in `~/Desktop/shorcheck-try` (where you ran the command), not
in the repo. Check a few findings by hand: are they real? Anything obviously missed?

**Languages.** Python is parsed properly; JavaScript/TypeScript, Go, Java, Kotlin and
Scala (plus Spring/Tomcat TLS settings in `.properties`/`.yml`/`.xml`) are matched
line by line. Other languages (C#, PHP, Ruby, Swift, C/C++, Rust) only get the
generic checks (committed private keys, database TLS settings, server config).
The page header shows how many files of each language were read.

**A green "No findings" card is a real result**, not a failure: the code has no
quantum-breakable or weak crypto of its own. Typical for web apps that sign JWTs
with HS256 (HMAC: quantum-safe) and leave TLS to a load balancer. The inventory
still lists what it saw and why each item is not a finding, and the card says what
a code scan cannot see (TLS at the ingress, dependencies): scan the deployed
hostname for that, as in step 2.

**More repos.** One page per repo:

```bash
for r in paramiko/paramiko square/okhttp jwtk/jjwt panva/jose golang-jwt/jwt auth0/java-jwt jpadilla/pyjwt; do
  shorcheck https://github.com/$r --no-open
done
open shorcheck-*.html
```

(Several targets in one command, `shorcheck URL1 URL2`, give one combined page.)

## 4. Diff mode: the CI story (5 minutes)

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
cd ..
```

Expect `0 new, 1 worse, 0 unchanged, 1 fixed` in the terminal and exit code 1, and
the page (`demo/shorcheck-demo.html`) opens leading with the same numbers: **1 new
or worse** (the RSA/EC signature finding gained a line: the EC key, tagged
**worse**) and **1 fixed** (MD5, under "Fixed since the baseline"). Click **only new
or worse** to see just what this change introduced. The RSA line moved but is not
"new": matching ignores line numbers.

Run it again with `--fail-on high`: exit code 0, because nothing new is that severe.

## 5. Other formats (2 minutes)

HTML is the default. For anything else, name the file and the extension picks the
format:

```bash
shorcheck https://github.com/FiloSottile/age --out age.md        # Markdown, for a wiki or a ticket
shorcheck https://github.com/FiloSottile/age --out age.sarif     # GitHub code scanning
shorcheck https://github.com/FiloSottile/age --out age.cdx.json  # CycloneDX 1.6 CBOM
shorcheck cloudflare.com --out cf.json                           # the full data model
```

- **SARIF** is what GitHub code scanning reads (Security tab, PR annotations).
- **CBOM** is CycloneDX 1.6, the emerging "cryptography bill of materials" standard
  that compliance and asset-management tools import.
- **JSON** is the full data model; every other format is built from it.

`--no-open` writes the HTML without opening it (CI sets that automatically).

## 6. Google Cloud (optional, 5 minutes)

Uses your own login (`gcloud auth application-default login`), read-only:

```bash
shorcheck gcp --project shorcheck-sandbox
```

The sandbox is empty now (0 findings). For a real project,
`deploy/gcp/shorcheck-reader-role.yaml` in the repo is the minimal read-only role.

## 6b. AWS (optional, 5 minutes)

Uses the `shorcheck-test` profile you set up (the internal dev legacy account).
Read-only: the client refuses anything but Describe/List/Get calls. If the login
has expired, run `aws sso login --profile shorcheck-test` first.

```bash
shorcheck aws --profile shorcheck-test --region eu-west-1
```

Look at the **TLS policies** table: min TLS and post-quantum key exchange per
policy is the quick answer to "which of our public endpoints are quantum-safe
today?". In this account you should see three CloudFront distributions (all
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
      - uses: Rounak183/shorcheck@v0.10.0
        with:
          fail-on: high
          baseline-ref: ${{ github.event.pull_request.base.sha }}
          upload: "false"   # set to "true" on public repos / with GitHub Advanced Security
```

The run page gets the report as its summary. In a pull request, only findings that
the PR adds can fail the job.

## Every option

The short form covers most uses. The subcommands give every option:
`shorcheck code --help`, `shorcheck scan --help`, `shorcheck gcp --help`,
`shorcheck aws --help`. For example `shorcheck scan example.com:8443 --ssh host`.

## Questions worth answering while you test

Write these down; they decide what to show in the announcement:

1. Which finding surprised you most?
2. Any false positives? (a finding that isn't real crypto use)
3. Anything you expected it to find and it didn't?
4. Is the HTML report clear for someone who has never seen shorcheck?

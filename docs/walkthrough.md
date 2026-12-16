# shorcheck: a quick walkthrough

About 15 minutes. One command does everything:

> **`shorcheck <project>`** checks the project's code, its dependencies, the
> hostnames it serves and the cloud accounts it deploys to, then saves one HTML
> report (`shorcheck-<name>.html`) in the current folder and opens it.

## Why

A large quantum computer breaks RSA and elliptic curves (ECDH, ECDSA, Ed25519).
AES, SHA-2 and HMAC are fine. So the job is to **find where we use the breakable
kind, and who can change it.** Most of it is not in our code but in transport (TLS)
and cloud settings, which is why shorcheck looks at all of them.

Each finding has two scores:

- **Quantum risk**: `high` = key exchange; traffic recorded today can be decrypted
  later, so fix first. `medium` = signatures and certificates. `low` = symmetric
  crypto. `none` = already post-quantum.
- **Severity**: how urgently to act, counting ordinary weaknesses too (TLS 1.0,
  MD5, unencrypted database connections, keys committed to git).

## 1. Install

```bash
brew install pipx && pipx ensurepath          # once, then open a new terminal tab
pipx install "shorcheck[gcp,aws]"
shorcheck --version                           # shorcheck 0.14.1
```

Upgrading: `pipx install --force "shorcheck[gcp,aws]==0.14.1" --pip-args="--no-cache-dir"`.

## 2. Try it on a public repo

```bash
mkdir -p ~/Desktop/shorcheck-try && cd ~/Desktop/shorcheck-try
shorcheck https://github.com/FiloSottile/age
```

`age` is an encryption tool, so there is plenty to find. On the page:

- **What was checked** (the first cards): what was scanned, and what was skipped
  and why. An empty report only means "clean" for the parts marked done.
- The **charts** and **findings**: click one to see the file and line, a short
  snippet and the owner. Findings in test code are hidden unless you tick
  **include test code**.
- The **Inventory**: every crypto use found, including the harmless ones.

## 3. Scan one of our projects

Run it **from the project's folder**:

```bash
cd ~/path/to/project
shorcheck .
```

shorcheck reads the code and dependencies, then asks before going further:

- **Hostnames** found in the deployment files (Kubernetes, Terraform, nginx):
  "Check their live TLS now?" sends one handshake to each.
- **AWS**: asks for the profile(s) to read. A project often uses more than one
  account (one it is deployed to, one for development data); give them all,
  separated by commas: `deploy, data`. The names are the ones
  `aws configure list-profiles` shows; log in first with
  `aws sso login --profile NAME`. To add an account, run `aws configure sso` once.
- **Google Cloud**: asks for the project ID (log in with
  `gcloud auth application-default login`).

Press Enter to skip any of them. Cloud scans only read configuration.

Or give the answers up front, with no questions:

```bash
shorcheck . --aws-profile deploy --aws-profile data --aws-region eu-west-1
```

The report then has one **What was checked** row per account, and every AWS finding
says which account it is in. Typical findings: S3 buckets that accept plain HTTP,
databases that accept unencrypted connections, old TLS policies, old SSH keys.

**Keep it internal.** Reports on company or client projects contain bucket names,
account numbers and client names: don't post them, and don't commit them (add
`shorcheck-*.html` to the repo's `.gitignore`). Only scan accounts Multiverse owns.

## 4. Also useful

| To | Run |
|---|---|
| skip the network and the questions | `shorcheck . --code-only` |
| check an extra hostname | `shorcheck . --host api.example.com` |
| check endpoints only | `shorcheck example.com api.example.com:8443` |
| save elsewhere, or as Markdown, SARIF, CBOM, JSON | `shorcheck . --out report.md` (the extension picks the format) |
| see what changed since last time | `shorcheck . --baseline last.json` (see below) |
| every option | `shorcheck . --help`, `shorcheck aws --help`, `shorcheck gcp --help` |

**Comparing with an earlier scan (diff mode).** Save a scan as JSON, fix things, then
scan again against it. Each finding is marked new, worse, unchanged or fixed, and
`--fail-on` counts only the new and worse ones. Handy to show that fixes landed, and
in CI so a pull request fails only for problems it adds:

```bash
shorcheck . --out before.json
# ... fix things ...
shorcheck . --baseline before.json
```

**In GitHub Actions:** add `- uses: Rounak183/shorcheck@v0.14.1` with
`fail-on: high` to a workflow; see the README for the full example.

## Questions worth answering while you test

1. Which finding surprised you most?
2. Any false positives?
3. Anything it should have found and didn't?
4. Did it find the hostnames and cloud accounts your project really uses?
5. Is the report clear to someone who has never seen shorcheck?

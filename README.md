# shorcheck

*Portero* (Spanish): goalkeeper. shorcheck is the goalkeeper that stops Shor's algorithm before it scores.

**Post-quantum cryptography inventory for code, cloud and live endpoints.**

shorcheck builds an evidence-based inventory of the cryptography your systems
actually use, rates each item's exposure to a future quantum computer, and writes a
report you can hand to an auditor or regulator.

Milestone M1 (this release) covers **live endpoints**: TLS, SSH and DNSSEC. Cloud
configuration collectors and CBOM output follow (see [ROADMAP.md](ROADMAP.md)).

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
pip install -e ".[dev]"     # from a checkout; Python >= 3.10
```

This installs the `shorcheck` command. El Portero fans can type `portero` instead: it is the same command.

## Use

```bash
shorcheck scan cloudflare.com google.com github.com --ssh github.com
shorcheck scan api.example.com:8443 --owner platform-team --format json --out scan.json
shorcheck scan example.org --no-dns --timeout 10
```

| Option | Meaning |
|---|---|
| `HOST[:PORT] ...` | TLS endpoints (default port from `--port`, 443) |
| `--ssh HOST[:PORT]` | SSH endpoint, repeatable (default port 22) |
| `--format md\|json` | Markdown report for people, JSON (the data model) for machines |
| `--out FILE` | write to a file instead of stdout |
| `--owner TEAM` | record the owning team on every item |
| `--no-dns` | skip DNSSEC |

## What is checked

| Check | How |
|---|---|
| Hybrid post-quantum key exchange (`X25519MLKEM768`, 0x11EC) | Hand-built TLS 1.3 ClientHello offering only that group, with a well-formed ML-KEM-768 key share; the ServerHello `key_share` (or the alert) says whether the server accepts it |
| TLS 1.0 / 1.1 still accepted | Hand-built ClientHello capped at that version |
| TLS 1.2 static RSA key exchange (no forward secrecy) | Hand-built ClientHello offering only `TLS_RSA_*` suites |
| Negotiated version and cipher, certificate key type/size, signature algorithm, issuer, expiry, chain validity | Normal handshake via Python's `ssl` |
| SSH key exchange and host key algorithms, post-quantum hybrids (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) | Read the server's KEXINIT, then disconnect |
| DNSSEC | DNSKEY at the zone, DS at the parent, DNSKEY at the parent; algorithms recorded |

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

## Output

The Markdown report has a summary table per endpoint, the findings (severity,
quantum risk, owner, recommendation) and an evidence section per asset with the
raw result and a reproduce command. The JSON output is the serialised data model
(`Asset → CryptoUse → Evidence`, `Owner`, `Finding`); it is the basis for the
CycloneDX CBOM planned in M3.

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
(assets → findings), `report.py`, `cli.py`.

Only probe systems you are authorised to test.

## License

Apache-2.0. See [LICENSE](LICENSE).

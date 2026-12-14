# Byte fixtures

Hex dumps of the first TLS record (or SSH KEXINIT payload) returned by public
hosts to shorcheck's hand-built hellos, recorded once so the parsers can be
tested without a network. They contain only public handshake data.

| File | What |
|---|---|
| `cloudflare_pq_serverhello.hex` | cloudflare.com: TLS 1.3 ServerHello selecting X25519MLKEM768 (1120-byte key share) |
| `github_pq_alert.hex` | github.com: handshake_failure alert to an X25519MLKEM768-only ClientHello |
| `google_tls10_serverhello.hex` | google.com: TLS 1.0 ServerHello to a TLS 1.0 ClientHello |
| `github_ssh_kexinit.hex` | github.com:22: SSH_MSG_KEXINIT payload |

Synthetic messages (HelloRetryRequest, fragmented records, ...) are built in
the tests themselves.

## Code scanner fixtures

`code/sample_repo/` is a small synthetic repository for `shorcheck code`: one
file per language and config type with known lines to find (and lines that must
*not* be found: comments, strings, TLS 1.2 minimums, SHA-256). It is never
imported or executed. `keys/server.key` is a fake RSA key header with fake base64
content; the tests check that the content never appears in any report.
`node_modules/`, `vendor/` and `static/app.min.js` check that vendored and
minified files are skipped.

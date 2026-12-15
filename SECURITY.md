# Security policy

shorcheck is a security tool, so reports about its own security are very welcome.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private
reporting instead: **Security → Report a vulnerability** on
https://github.com/Rounak183/shorcheck. You should get a first reply within a few days.

Useful things to include: the shorcheck version (`shorcheck --version`), what you ran,
what happened, and what you expected.

## What counts

- shorcheck printing or storing secret material (private keys, passwords, tokens)
  from a scanned repository in its reports. It is designed never to do this.
- shorcheck executing, importing or installing code from a scanned repository.
- A crafted server or repository that makes shorcheck crash in a way that could be abused,
  or that makes it report a wrong result with high confidence (for example, falsely
  reporting post-quantum key exchange as supported).

## Supported versions

Only the latest release gets fixes while shorcheck is in alpha (0.x).

## Scope reminder

Only scan systems and repositories you are authorised to test.

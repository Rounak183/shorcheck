"""DNSSEC check: is the zone signed, and is it chained to its parent?

A zone is DNSSEC-protected end to end when:

* the zone publishes DNSKEY records (its signing keys), and
* the parent zone publishes a DS record for it (a hash of the child's key),
  which is what links the child into the chain of trust from the root.

We also record the DNSKEY algorithm numbers: today they are classical
(8 = RSASHA256, 13 = ECDSAP256SHA256, 15 = Ed25519), i.e. quantum-vulnerable
signatures that will need replacing once post-quantum DNSSEC algorithms exist.
Only public DNS data is read.
"""

from __future__ import annotations

import dns.exception
import dns.name
import dns.resolver

from ..model import Evidence, utc_now

DNSSEC_ALGORITHMS = {
    5: "RSASHA1",
    7: "RSASHA1-NSEC3-SHA1",
    8: "RSASHA256",
    10: "RSASHA512",
    13: "ECDSAP256SHA256",
    14: "ECDSAP384SHA384",
    15: "ED25519",
    16: "ED448",
}


def _query(name: dns.name.Name, rdtype: str, resolver: dns.resolver.Resolver) -> list:
    try:
        return list(resolver.resolve(name, rdtype, raise_on_no_answer=False) or [])
    except (dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.resolver.NoAnswer):
        return []


def check_dnssec(host: str, timeout: float = 5.0) -> Evidence:
    evidence = Evidence(
        method="dnssec",
        target=host,
        timestamp=utc_now(),
        command="",
        result={},
    )
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    try:
        zone = dns.resolver.zone_for_name(host, resolver=resolver)
        parent = zone.parent() if zone != dns.name.root else zone
        dnskeys = _query(zone, "DNSKEY", resolver)
        ds = _query(zone, "DS", resolver)  # DS lives in the parent zone
        parent_dnskeys = _query(parent, "DNSKEY", resolver)
    except (dns.exception.DNSException, OSError) as exc:
        evidence.ok, evidence.error = False, f"{type(exc).__name__}: {exc}"
        evidence.result["status"] = "error"
        return evidence

    zone_text = zone.to_text()
    algorithms = sorted({rr.algorithm for rr in dnskeys})
    evidence.command = (
        f"dig +short DNSKEY {zone_text}; dig +short DS {zone_text}; "
        f"dig +short DNSKEY {parent.to_text()}"
    )
    signed = bool(dnskeys) and bool(ds)
    evidence.result.update(
        {
            "status": "signed" if signed else ("partial" if (dnskeys or ds) else "unsigned"),
            "zone": zone_text,
            "parent_zone": parent.to_text(),
            "zone_dnskey_count": len(dnskeys),
            "zone_ds_count": len(ds),
            "parent_dnskey_count": len(parent_dnskeys),
            "dnskey_algorithms": [DNSSEC_ALGORITHMS.get(a, str(int(a))) for a in algorithms],
            "resolvers": list(resolver.nameservers),
        }
    )
    return evidence

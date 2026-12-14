"""Render a ScanResult as Markdown (for people) or JSON (for machines)."""

from __future__ import annotations

import json
from collections import Counter

from .model import Asset, AssetType, Evidence, ScanResult, Severity

_MARK = {
    "supported": "yes",
    "not_supported": "**no**",
    "accepted": "**accepted**",
    "rejected": "rejected",
    "signed": "signed",
    "unsigned": "**unsigned**",
    "partial": "**partial**",
    "error": "could not test",
    None: "n/a",
}


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _status(asset: Asset, method: str) -> str | None:
    for ev in asset.evidence:
        if ev.method == method:
            return ev.result.get("status")
    return None


def _evidence(asset: Asset, method: str) -> Evidence | None:
    return next((ev for ev in asset.evidence if ev.method == method), None)


def _short_result(result: dict) -> dict:
    out = {}
    for k, v in result.items():
        if isinstance(v, str) and k.endswith("_hex") and len(v) > 96:
            v = f"{v[:96]}... ({len(v) // 2} bytes)"
        out[k] = v
    return out


def render_json(result: ScanResult) -> str:
    return result.to_json() + "\n"


def render_markdown(result: ScanResult) -> str:
    assets = {a.id: a for a in result.assets}
    by_asset = Counter(f.asset_id for f in result.findings)
    sev_count = Counter(f.severity for f in result.findings)
    lines: list[str] = []
    add = lines.append

    add("# shor-portero report")
    add("")
    add("Post-quantum cryptography inventory for live endpoints.")
    add("")
    add(f"- Tool: shor-portero {result.version}")
    add(f"- Scan window: {result.started_at} to {result.finished_at}")
    add(f"- Targets: {', '.join(result.targets)}")
    add(
        f"- Local OpenSSL: {result.environment.get('local_openssl')} "
        "(post-quantum and legacy TLS checks do not depend on it)"
    )
    add("- Findings: " + ", ".join(f"{sev_count.get(s, 0)} {s.value}" for s in Severity))
    add("")

    tls = [
        a
        for a in result.assets
        if a.type == AssetType.ENDPOINT and a.properties.get("protocol") == "TLS"
    ]
    ssh = [
        a
        for a in result.assets
        if a.type == AssetType.ENDPOINT and a.properties.get("protocol") == "SSH"
    ]
    zones = {a.name.rstrip("."): a for a in result.assets if a.type == AssetType.DNS_ZONE}

    add("## Summary")
    add("")
    if tls:
        add(
            "| Endpoint | PQ hybrid key exchange (X25519MLKEM768) | Default handshake | TLS 1.0 | "
            "TLS 1.1 | TLS 1.2 RSA key exchange | Certificate | DNSSEC | Findings |"
        )
        add("|---|---|---|---|---|---|---|---|---|")
        for a in tls:
            default = _evidence(a, "tls-default")
            hs = "could not test"
            cert_txt = "n/a"
            if default and default.ok:
                hs = f"{default.result.get('version')} {default.result.get('cipher')}"
                cert = default.result.get("certificate") or {}
                if cert:
                    size = cert.get("public_key_size")
                    curve = cert.get("public_key_params", {}).get("curve")
                    cert_txt = f"{cert['public_key_type']} {curve or size}, expires {cert['not_after'][:10]}"
            host = a.name.rsplit(":", 1)[0]
            zone = _zone_for(host, zones)
            dns_status = _MARK.get(zone.properties.get("status")) if zone else "n/a"
            add(
                "| "
                + " | ".join(
                    _cell(x)
                    for x in [
                        a.name,
                        _MARK.get(_status(a, "tls-pq-hybrid"), "?"),
                        hs,
                        _MARK.get(_status(a, "tls-legacy-1.0"), "?"),
                        _MARK.get(_status(a, "tls-legacy-1.1"), "?"),
                        _MARK.get(_status(a, "tls-rsa-kex"), "?"),
                        cert_txt,
                        dns_status,
                        _findings_count(result, a),
                    ]
                )
                + " |"
            )
        add("")
    if ssh:
        add(
            "| SSH endpoint | PQ hybrid key exchange | Key exchanges offered | Host key types | Findings |"
        )
        add("|---|---|---|---|---|")
        for a in ssh:
            ev = a.evidence[0]
            if not ev.ok:
                add(f"| {_cell(a.name)} | could not test | | | {by_asset.get(a.id, 0)} |")
                continue
            pq = ev.result.get("pq_kex_offered") or []
            kex = [
                k
                for k in ev.result.get("kex_algorithms", [])
                if not k.startswith(("ext-info-", "kex-strict-"))
            ]
            add(
                "| "
                + " | ".join(
                    _cell(x)
                    for x in [
                        a.name,
                        ("yes: " + ", ".join(pq)) if pq else "**no**",
                        ", ".join(kex),
                        ", ".join(ev.result.get("server_host_key_algorithms", [])),
                        by_asset.get(a.id, 0),
                    ]
                )
                + " |"
            )
        add("")

    add("## Findings")
    add("")
    if not result.findings:
        add("No findings.")
        add("")
    else:
        add("| # | Severity | Quantum risk | Rule | Asset | Owner | Finding |")
        add("|---|---|---|---|---|---|---|")
        for i, f in enumerate(result.findings, 1):
            add(
                "| "
                + " | ".join(
                    _cell(x)
                    for x in [
                        i,
                        f.severity.value,
                        f.quantum_risk.value,
                        f.rule_id,
                        assets[f.asset_id].name if f.asset_id in assets else f.asset_id,
                        f.owner.name,
                        f.title,
                    ]
                )
                + " |"
            )
        add("")
        for i, f in enumerate(result.findings, 1):
            add(f"### {i}. {f.rule_id}: {f.title}")
            add("")
            add(f"- Asset: `{f.asset_id}`")
            add(f"- Severity: {f.severity.value}; quantum risk: {f.quantum_risk.value}")
            owner_note = f" ({f.owner.note})" if f.owner.note else ""
            add(f"- Owner: {f.owner.name} [{f.owner.kind.value}]{owner_note}")
            add("- Evidence: " + "; ".join(f"`{e.method}` at {e.timestamp}" for e in f.evidence))
            add("")
            add(f.description)
            add("")
            add(f"**Recommendation:** {f.recommendation}")
            add("")

    failed = [(a, ev) for a in result.assets for ev in a.evidence if not ev.ok]
    if failed:
        add("## Could not test")
        add("")
        for a, ev in failed:
            add(f"- `{a.id}` / `{ev.method}`: {ev.error}")
        add("")

    add("## Evidence")
    add("")
    add(
        "Every check below lists how it was made, when, an equivalent command to "
        "reproduce it by hand, and the raw result."
    )
    add("")
    for a in result.assets:
        add(f"### `{a.id}`")
        add("")
        if a.crypto_uses:
            add("| Crypto use | Purpose | Protocol | Key size | Quantum risk |")
            add("|---|---|---|---|---|")
            for u in a.crypto_uses:
                add(
                    "| "
                    + " | ".join(
                        _cell(x)
                        for x in [
                            u.algorithm,
                            u.purpose.value,
                            u.protocol,
                            u.key_size or "",
                            u.quantum_risk.value,
                        ]
                    )
                    + " |"
                )
            add("")
        for ev in a.evidence:
            add(
                f"**{ev.method}** at {ev.timestamp}, status `{ev.result.get('status')}`"
                + (f", error: {ev.error}" if ev.error else "")
            )
            add("")
            if ev.command:
                add(f"Reproduce: `{ev.command}`")
                add("")
            add("```json")
            add(json.dumps(_short_result(ev.result), indent=2, default=str))
            add("```")
            add("")
    return "\n".join(lines)


def _zone_for(host: str, zones: dict[str, Asset]) -> Asset | None:
    """Most specific DNS zone that contains ``host``."""
    best = None
    for name, asset in zones.items():
        if host == name or host.endswith("." + name):
            if best is None or len(name) > len(best.name):
                best = asset
    return best


def _findings_count(result: ScanResult, endpoint: Asset) -> str:
    """Count findings on the endpoint and its certificate."""
    ids = {endpoint.id, endpoint.properties.get("certificate")}
    sev = Counter(f.severity.value for f in result.findings if f.asset_id in ids)
    if not sev:
        return "0"
    return ", ".join(
        f"{n} {s}" for s, n in sorted(sev.items(), key=lambda kv: Severity(kv[0]).rank)
    )

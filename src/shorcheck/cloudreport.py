"""Markdown report for cloud configuration scans (Google Cloud and AWS)."""

from __future__ import annotations

from collections import Counter

from .baseline import with_section
from .model import AssetType, ScanResult, Severity


def _cell(text: object) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def _row(add, cells) -> None:
    add("| " + " | ".join(_cell(c) for c in cells) + " |")


def _pq(value: object) -> str:
    return {True: "yes", False: "**no**"}.get(value, "not visible")  # type: ignore[arg-type]


def render_cloud_markdown(result: ScanResult) -> str:
    lines: list[str] = []
    add = lines.append
    assets = {a.id: a for a in result.assets}
    sev = Counter(f.severity for f in result.findings)
    aws = result.environment.get("scan_type") == "aws"
    cloud = "AWS" if aws else "Google Cloud"
    scope = "Account" if aws else "Project"

    add(f"# shorcheck {cloud} report")
    add("")
    add(f"Post-quantum cryptography inventory of {cloud} configuration.")
    add("")
    add(f"- Tool: shorcheck {result.version}")
    add(f"- Scan window: {result.started_at} to {result.finished_at}")
    if aws:
        regions = result.environment.get("regions") or []
        add(
            f"- Account: {', '.join(t.removeprefix('aws://') for t in result.targets)}; "
            f"{len(regions)} region(s): {', '.join(regions)}"
        )
    else:
        add(f"- Projects: {', '.join(t.removeprefix('gcp://') for t in result.targets)}")
    add(
        f"- Credentials: {result.environment.get('credentials')}; "
        f"{result.environment.get('api_calls')} read-only API calls"
    )
    add("- Findings: " + ", ".join(f"{sev.get(s, 0)} {s.value}" for s in Severity))
    add("")
    for proj, err in result.environment.get("errors", {}).items():
        add(f"**Could not scan** `{proj}`: {err}")
        add("")

    add("## Coverage")
    add("")
    add(f"| {scope} | Collector | Status | Resources | Note |")
    add("|---|---|---|---|---|")
    for a in result.assets:
        if a.type != AssetType.CLOUD_PROJECT:
            continue
        for name, st in a.properties.get("collectors", {}).items():
            note = st.get("note") or ("" if st.get("status") == "ok" else st.get("message", ""))
            _row(
                add,
                [a.properties["project"], name, st.get("status"), st.get("resources", ""), note],
            )
    add("")

    frontends = [a for a in result.assets if a.type == AssetType.LB_FRONTEND]
    if frontends:
        add("## Load balancer frontends")
        add("")
        add(
            "| Frontend | Scheme | TLS policy | Min TLS / PQ key exchange | Certificates | Probe |"
            if aws
            else "| Frontend | Scheme | SSL policy | Profile / min TLS | Certificates | Probe |"
        )
        add("|---|---|---|---|---|---|")
        for fe in frontends:
            pol = assets.get(fe.properties.get("ssl_policy", ""))
            certs = [assets[c] for c in fe.properties.get("certificates", []) if c in assets]
            cert_txt = "; ".join(
                f"{c.name} ({c.crypto_uses[0].algorithm} {c.crypto_uses[0].key_size}, "
                f"until {c.properties.get('not_after', '')[:10]})"
                for c in certs
            ) or ("certificate map" if fe.properties.get("certificate_map") else "")
            _row(
                add,
                [
                    fe.name,
                    fe.properties.get("scheme"),
                    pol.name if pol else "?",
                    (
                        f"{pol.properties.get('min_tls_version')} / PQ {_pq(pol.properties.get('pq'))}"
                        if aws
                        else f"{pol.properties.get('profile')} / {pol.properties.get('min_tls_version')}"
                    )
                    if pol
                    else "",
                    cert_txt,
                    f"`{fe.properties['probe']}`" if fe.properties.get("probe") else "internal",
                ],
            )
        add("")
        add(
            "PQ key exchange is inferred from the policy; run the probe commands to confirm "
            "it on the live frontends."
            if aws
            else "The SSL policy does not show whether post-quantum key exchange is "
            "negotiated; run the probe commands to check it on the live frontends."
        )
        add("")

    add("## Findings")
    add("")
    if not result.findings:
        add("No findings.")
        add("")
    else:
        add("| # | Severity | Quantum risk | Rule | Resource | Finding | Owner |")
        add("|---|---|---|---|---|---|---|")
        for i, f in enumerate(result.findings, 1):
            a = assets.get(f.asset_id)
            _row(
                add,
                [
                    i,
                    f.severity.value,
                    f.quantum_risk.value,
                    f.rule_id,
                    a.name if a else f.asset_id,
                    f.title,
                    f.owner.name,
                ],
            )
        add("")
        add("### Details")
        add("")
        for i, f in enumerate(result.findings, 1):
            add(
                f"**{i}. {f.title}** ({f.rule_id}, {f.severity.value}, quantum risk "
                f"{f.quantum_risk.value})"
            )
            add("")
            add(f.description)
            add("")
            add(f"*What to do:* {f.recommendation}")
            add("")
            cmds = list(dict.fromkeys(e.command for e in f.evidence if e.command))
            for cmd in cmds[:3]:
                add(f"- Check: `{cmd}`")
            if cmds:
                add("")

    certs = [a for a in result.assets if a.type == AssetType.CERTIFICATE]
    if certs:
        add("## Certificates")
        add("")
        add("| Certificate | Source | Key | Signature | Expires | Managed by | Used by |")
        add("|---|---|---|---|---|---|---|")
        for c in certs:
            key, sig = c.crypto_uses[0], c.crypto_uses[1]
            curve = key.parameters.get("curve")
            _row(
                add,
                [
                    c.name,
                    f"{c.properties.get('source')}: {c.properties.get('resource')}",
                    f"{key.algorithm} {curve or key.key_size}",
                    sig.algorithm,
                    c.properties.get("not_after", "")[:10],
                    c.properties.get("managed_by"),
                    ", ".join(c.properties.get("used_by", [])[:3]),
                ],
            )
        add("")

    keys = [a for a in result.assets if a.type == AssetType.KEY]
    if keys:
        add("## Keys")
        add("")
        add("| Key | Kind | Algorithm | Quantum risk | Details |")
        add("|---|---|---|---|---|")
        for k in keys:
            use = k.crypto_uses[0]
            if k.properties.get("kind") == "cloud-kms":
                rot = k.properties.get("rotation_days")
                details = (
                    f"{k.properties.get('kms_purpose')}, {k.properties.get('protection_level')}, "
                    f"rotation {f'{int(rot)} days' if rot else 'none'}"
                )
                if k.properties.get("live_versions") == 0:
                    details += "; all versions destroyed or scheduled for destruction (no findings)"
                elif k.properties.get("live_versions") is not None:
                    details += f"; {k.properties['live_versions']} live version(s)"
            elif k.properties.get("kind") == "aws-kms":
                rot = k.properties.get("rotation_days")
                details = (
                    f"{k.properties.get('kms_purpose')}, {k.properties.get('key_manager')}, "
                    f"{k.properties.get('key_state')}"
                )
                if k.properties.get("rotation_checked"):
                    details += f", rotation {f'{int(rot)} days' if rot else 'off'}"
                if k.properties.get("live_versions") == 0:
                    details += " (pending deletion: no findings)"
            elif k.properties.get("kind") == "ec2-key-pair":
                details = f"SSH key pair, {k.properties.get('age_days')} days old"
            else:
                details = f"{k.properties.get('age_days')} days old" + (
                    ", disabled" if k.properties.get("disabled") else ""
                )
            _row(
                add,
                [
                    k.name,
                    k.properties.get("kind"),
                    use.parameters.get("kms_algorithm")
                    or use.parameters.get("key_algorithm")
                    or use.algorithm,
                    use.quantum_risk.value,
                    details,
                ],
            )
        add("")

    dbs = [a for a in result.assets if a.type == AssetType.DATABASE]
    if dbs:
        add("## Databases")
        add("")
        if aws:
            add("| Instance | TLS required | Public | Server CA |")
        else:
            add("| Instance | SSL mode | Public IP | Server CA | At rest |")
        add("|---|---|---|---|" + ("" if aws else "---|"))
        for d in dbs:
            if aws:
                req = d.properties.get("tls_enforced")
                param = d.properties.get("tls_parameter")
                req_txt = (
                    "not read (option group)"
                    if not param
                    else f"{ {True: 'yes', False: '**no**'}.get(req, 'unknown (default)') } "
                    f"({param} = {d.properties.get('tls_parameter_value')})"
                )
                ca = d.properties.get("ca_identifier", "")
                if d.properties.get("ca_expired"):
                    ca += " (**expired**)"
                _row(add, [d.name, req_txt, d.properties.get("public_ip"), ca])
                continue
            ca = assets.get(d.properties.get("server_ca", ""))
            ca_txt = (
                f"{ca.crypto_uses[0].algorithm} {ca.crypto_uses[0].key_size}, until "
                f"{ca.properties.get('not_after', '')[:10]}"
                if ca
                else ""
            )
            _row(
                add,
                [
                    d.name,
                    d.properties.get("ssl_mode"),
                    d.properties.get("public_ip"),
                    ca_txt,
                    d.properties.get("encryption", ""),
                ],
            )
        add("")

    stores = [a for a in result.assets if a.type == AssetType.STORAGE]
    if stores and aws:
        add("## Storage (S3, DynamoDB)")
        add("")
        add("| Resource | TLS required | Minimum TLS required | At rest |")
        add("|---|---|---|---|")
        for st in stores:
            p = st.properties
            if p.get("service") == "s3":
                req = {True: "yes", False: "**no**"}.get(p.get("tls_required"), "not readable")
                min_tls = p.get("min_tls_required") or "not set"
            else:
                req, min_tls = "AWS endpoint (see below)", "-"
            _row(add, [st.name, req, min_tls, p.get("encryption", "")])
        add("")
    elif stores:
        add("## Storage (Cloud Storage, Firestore, Spanner, Bigtable)")
        add("")
        add("| Resource | In transit | At rest |")
        add("|---|---|---|")
        for st in stores:
            _row(add, [st.name, "Google endpoint (see below)", st.properties.get("encryption")])
        add("")

    endpoints = [a for a in result.assets if a.type == AssetType.ENDPOINT]
    if endpoints:
        add(f"## {cloud} service endpoints (TLS tested live)")
        add("")
        add("| Endpoint | Post-quantum key exchange | Negotiated |")
        add("|---|---|---|")
        for ep in endpoints:
            pq = next((e for e in ep.evidence if e.method == "tls-pq-hybrid"), None)
            status = (pq.result.get("status") if pq and pq.ok else "error") if pq else "?"
            default = next((e for e in ep.evidence if e.method == "tls-default"), None)
            neg = ""
            if default and default.ok:
                neg = f"{default.result.get('version', '')} {default.result.get('cipher', '')}"
            _row(add, [ep.name, _pq(status == "supported"), neg.strip()])
        add("")

    add("## Limitations")
    add("")
    for item in result.environment.get("limitations", []) + result.environment.get("notes", []):
        add(f"- {item}")
    add("")
    return "\n".join(with_section(lines, result))

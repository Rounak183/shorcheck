"""Render a ScanResult as one self-contained HTML page: charts, filters, evidence.

The page makes no network requests: styles, script and data are all inline, so it
can be opened from disk, attached to a ticket or mailed. Scan data is embedded as
JSON and rendered with ``textContent`` only, never as HTML, so a hostile snippet
from a scanned repository cannot run script in the viewer's browser.

It carries the same redacted metadata as the Markdown report (algorithms, file
paths, line numbers, truncated snippets, reproduce commands), never key material.
"""

from __future__ import annotations

import json
import re
from collections import Counter

from .model import Asset, AssetType, Finding, ScanResult

_EVIDENCE_SHOWN = 10
_INVENTORY_CAP = 1000
_TEXT_CAP = 200

_SCAN_LABEL = {
    "code": "Source code",
    "gcp": "Google Cloud",
    "aws": "AWS",
    "endpoints": "Live endpoints",
    "project": "Project",
}


def _clip(value: object, cap: int = _TEXT_CAP) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= cap else text[: cap - 1] + "…"


def _scan_type(result: ScanResult) -> str:
    return result.environment.get("scan_type") or "endpoints"


def _counted(f: Finding, include_tests: bool) -> bool:
    return include_tests or not f.properties.get("test_code")


def _evidence_view(f: Finding) -> list[dict]:
    out = []
    for ev in f.evidence[:_EVIDENCE_SHOWN]:
        r = ev.result or {}
        item = {"method": _clip(ev.method, 120), "target": _clip(ev.target, 160)}
        if "snippet" in r:
            item["line"] = r.get("line")
            item["snippet"] = _clip(r.get("snippet"), 120)
            if r.get("note"):
                item["note"] = _clip(r["note"])
        else:
            facts = {}
            for k, v in r.items():
                if k.endswith("_hex") or isinstance(v, (dict, list)) and len(str(v)) > _TEXT_CAP:
                    continue
                facts[k] = _clip(v if not isinstance(v, (dict, list)) else json.dumps(v))
                if len(facts) >= 8:
                    break
            item["facts"] = facts
        if ev.command:
            item["command"] = _clip(ev.command, 400)
        if not ev.ok:
            item["error"] = _clip(ev.error)
        out.append(item)
    return out


def _location(f: Finding, assets: dict[str, Asset]) -> str:
    p = f.properties
    if p.get("path"):
        lines = p.get("lines") or []
        shown = ",".join(map(str, lines[:3])) + ("…" if len(lines) > 3 else "")
        return f"{p['path']}:{shown}" if shown else p["path"]
    a = assets.get(f.asset_id)
    return a.name if a else f.asset_id


def _algorithm(f: Finding) -> str:
    for ev in f.evidence:
        alg = (ev.result or {}).get("algorithm")
        if alg:
            return str(alg)
    return ""


def _source_label(f: Finding) -> str:
    """Code, Dependencies, AWS · PROFILE, AWS service endpoints, ..."""
    from .project import KIND_LABEL, source_of

    p = f.properties
    if p.get("aws_service_endpoint"):
        return "AWS service endpoints"
    if p.get("gcp_service_endpoint"):
        return "Google service endpoints"
    label = KIND_LABEL.get(source_of(f), source_of(f))
    return label + (f" · {p['aws_profile']}" if p.get("aws_profile") else "")


def _finding_view(i: int, f: Finding, assets: dict[str, Asset]) -> dict:

    p = f.properties
    a = assets.get(f.asset_id)
    return {
        "source": _source_label(f) if "scan" in p else "",
        "n": i,
        "rule": f.rule_id,
        "title": _clip(f.title),
        "severity": f.severity.value,
        "risk": f.quantum_risk.value,
        "owner": _clip(f.owner.name, 120),
        "owner_kind": f.owner.kind.value,
        "asset": _clip(a.name if a else f.asset_id, 160),
        "asset_type": a.type.value if a else "",
        "where": _clip(_location(f, assets), 200),
        "algorithm": _clip(_algorithm(f), 80),
        "test": bool(p.get("test_code")),
        "kind": p.get("code_kind", ""),
        "baseline": p.get("baseline_state", ""),
        "description": f.description,
        "recommendation": f.recommendation,
        "evidence": _evidence_view(f),
        "more_evidence": max(0, len(f.evidence) - _EVIDENCE_SHOWN),
    }


def _crypto_mix(result: ScanResult, include_tests: bool) -> dict[str, int]:
    """Quantum risk of every algorithm use found, across the inventory."""
    mix = Counter()
    for a in result.assets:
        if a.type == AssetType.SOURCE_FILE and not include_tests:
            if a.properties.get("code_kind") == "test":
                continue
        for c in a.crypto_uses:
            if c.purpose.value in ("protocol", "symmetric", "hash"):
                continue  # the chart is about public-key crypto: what Shor breaks
            mix[c.quantum_risk.value] += 1
    return {r: mix.get(r, 0) for r in ("high", "medium", "none")}


def _endpoint_rows(result: ScanResult, assets: dict[str, Asset]) -> list[dict]:
    from .report import _MARK, _evidence, _status, _zone_for

    zones = {a.name.rstrip("."): a for a in result.assets if a.type == AssetType.DNS_ZONE}
    rows = []
    for a in result.assets:
        if a.type != AssetType.ENDPOINT:
            continue
        ids = {a.id, a.properties.get("certificate")}
        n = sum(1 for f in result.findings if f.asset_id in ids)
        proto = a.properties.get("protocol")
        row = {"name": a.name, "protocol": proto, "findings": n}
        if proto == "TLS":
            default = _evidence(a, "tls-default")
            cert = (default.result.get("certificate") or {}) if default and default.ok else {}
            curve = (cert.get("public_key_params") or {}).get("curve")
            zone = _zone_for(a.name.rsplit(":", 1)[0], zones)
            row.update(
                pq=_status(a, "tls-pq-hybrid"),
                tls10=_status(a, "tls-legacy-1.0"),
                tls11=_status(a, "tls-legacy-1.1"),
                rsa_kex=_status(a, "tls-rsa-kex"),
                cert=(
                    f"{cert.get('public_key_type')} {curve or cert.get('public_key_size')}"
                    if cert
                    else ""
                ),
                dnssec=zone.properties.get("status") if zone else None,
            )
        elif proto == "SSH" and a.evidence:
            ev = a.evidence[0]
            pq = (ev.result.get("pq_kex_offered") or []) if ev.ok else []
            row.update(
                pq=("supported" if pq else "not_supported") if ev.ok else "error",
                detail=", ".join(pq),
                hostkeys=", ".join(ev.result.get("server_host_key_algorithms", [])[:4]),
            )
        row["labels"] = {k: _MARK.get(v, str(v)) for k, v in row.items() if k in _STATUS_KEYS}
        rows.append(row)
    return rows


_STATUS_KEYS = ("pq", "tls10", "tls11", "rsa_kex", "dnssec")


def _policy_rows(result: ScanResult) -> list[dict]:
    rows = []
    for a in result.assets:
        if a.type != AssetType.TLS_POLICY:
            continue
        p = a.properties
        used = p.get("used_by") or []
        rows.append(
            {
                "name": _clip(a.name, 160),
                "service": p.get("service", ""),
                "region": p.get("region", ""),
                "min_tls": p.get("min_tls_version", ""),
                "pq": p.get("pq"),
                "used_by": len(used) if isinstance(used, list) else used,
                "findings": sum(1 for f in result.findings if f.asset_id == a.id),
            }
        )
    return rows


def _no_finding_reason(c) -> str:
    """Why a code inventory entry produced no finding, in a few words."""
    note = ((c.evidence[0].result or {}).get("note") if c.evidence else "") or ""
    if note:
        return note
    if c.quantum_risk.value == "none":
        return "already post-quantum"
    if c.purpose.value == "symmetric":
        return "symmetric (HMAC/AES): not broken by a quantum computer at 256 bits"
    if c.purpose.value == "hash":
        return "hash, not a security use"
    return "listed for the inventory"


def _inventory(result: ScanResult, include_tests: bool) -> list[dict]:
    rows = []
    by_asset = Counter(f.asset_id for f in result.findings if _counted(f, include_tests))
    # evidence targets that ended up in a finding (code scans: repo:path:line)
    in_finding = {e.target for f in result.findings for e in f.evidence}
    skip = (AssetType.REPOSITORY, AssetType.CLOUD_PROJECT)
    for a in result.assets:
        if a.type in skip or not a.crypto_uses:
            continue
        if a.type == AssetType.SOURCE_FILE and not include_tests:
            if a.properties.get("code_kind") == "test":
                continue
        uses: dict[str, list] = {}
        for c in a.crypto_uses:
            if c.algorithm in uses:
                continue
            reason = ""
            if a.type == AssetType.SOURCE_FILE and c.evidence:
                if c.evidence[0].target not in in_finding:
                    reason = _clip(_no_finding_reason(c), 120)
            uses[c.algorithm] = [_clip(c.algorithm, 60), c.quantum_risk.value, reason]
        rows.append(
            {
                "name": _clip(a.name, 200),
                "type": a.type.value,
                "owner": _clip(a.owner.name, 120),
                "uses": list(uses.values()),
                "findings": by_asset.get(a.id, 0),
            }
        )
    rows.sort(key=lambda r: (-r["findings"], r["name"]))
    return rows[:_INVENTORY_CAP]


def build_view(result: ScanResult) -> dict:
    """The data the page renders; plain JSON, no secrets (see module docstring)."""
    stype = _scan_type(result)
    include_tests = bool(result.environment.get("include_tests"))
    assets = {a.id: a for a in result.assets}
    findings = [_finding_view(i, f, assets) for i, f in enumerate(result.findings, 1)]
    counted = [f for f in result.findings if _counted(f, include_tests)]
    env = result.environment
    view = {
        "tool": result.tool,
        "version": result.version,
        "scan_type": stype,
        "scan_label": _SCAN_LABEL.get(stype, stype),
        "targets": [_clip(t, 200) for t in result.targets],
        "started_at": result.started_at,
        "finished_at": result.finished_at,
        "include_tests": include_tests,
        "counted": len(counted),
        "tests_excluded": len(result.findings) - len(counted),
        "assets": len(result.assets),
        "crypto_mix": _crypto_mix(result, include_tests),
        "findings": findings,
        "inventory": _inventory(result, include_tests),
        "limitations": [_clip(x, 400) for x in env.get("limitations", [])],
        "errors": {_clip(k, 200): _clip(v, 400) for k, v in (env.get("errors") or {}).items()},
        "notes": [_clip(x, 400) for x in (env.get("notes") or [])],
    }
    types = {a.type for a in result.assets}
    if stype == "endpoints" or AssetType.ENDPOINT in types:
        view["endpoints"] = _endpoint_rows(result, assets)
    if stype in ("gcp", "aws") or AssetType.TLS_POLICY in types:
        view["policies"] = _policy_rows(result)
        regions = list(env.get("regions") or [])
        for part in env.get("parts") or []:
            regions += [r for r in part["environment"].get("regions") or [] if r not in regions]
        view["regions"] = regions
    if env.get("coverage"):
        view["coverage"] = [
            {
                "check": _clip(c.get("check"), 40),
                "status": c.get("status", ""),
                "detail": _clip(c.get("detail"), 300),
            }
            for c in env["coverage"]
        ]
    if stype == "code" or AssetType.REPOSITORY in types:
        repos = [a for a in result.assets if a.type == AssetType.REPOSITORY]
        deps = [a.properties.get("dependencies") or {} for a in repos]
        view["dependencies"] = {
            "manifests": sum(len(d.get("manifests") or []) for d in deps),
            "packages": sum(d.get("packages", 0) for d in deps),
            "libraries": sum(d.get("crypto_libraries", 0) for d in deps),
        }
        view["files_scanned"] = sum(a.properties.get("files_scanned") or 0 for a in repos)
        langs: Counter = Counter()
        for a in repos:
            langs.update(a.properties.get("files_by_language") or {})
        view["languages"] = dict(langs.most_common())
        view["repos"] = [
            {"name": a.name, "commit": (a.properties.get("commit") or "")[:12]} for a in repos
        ]
    b = env.get("baseline")
    if b:
        view["baseline"] = {
            "file": _clip(b.get("file", ""), 200),
            "started_at": b.get("baseline_started_at", ""),
            "new": b.get("new", 0),
            "updated": b.get("updated", 0),
            "unchanged": b.get("unchanged", 0),
            "fixed": [
                {"title": _clip(x.get("title")), "subject": _clip(x.get("subject"))}
                for x in b.get("fixed", [])
            ],
            "unverified": len(b.get("unverified", [])),
        }
    return view


def _embed(data: dict) -> str:
    """JSON that is safe inside a <script> element."""
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return (
        text.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace(" ", "\\u2028")
        .replace(" ", "\\u2029")
    )


def render_html(result: ScanResult) -> str:
    view = build_view(result)
    title = f"shorcheck · {view['scan_label']} · {', '.join(view['targets'])[:80]}"
    title = title.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    # Fill the slots in one pass so text inside the data can never be taken for a slot.
    parts = {"TITLE": title, "CSS": _CSS, "JS": _JS, "DATA": _embed(view)}
    return re.sub(r"\{\{(TITLE|CSS|JS|DATA)\}\}", lambda m: parts[m.group(1)], _PAGE)


_CSS = r"""
:root{color-scheme:light;
--bg:#f6f6f4;--surface:#ffffff;--surface-2:#f0f0ee;--line:#e2e2de;
--text:#191919;--text-2:#5c5c5c;--text-3:#8a8a8a;--accent:#257de0;
--crit:#dc3c3d;--high:#f18a59;--med:#fbb315;--low:#8fa3b8;--info:#c4c4c4;
--q-high:#dc3c3d;--q-med:#fbb315;--q-low:#b9c3cd;--q-none:#0aac23;--good-text:#006c10;--bad-text:#b42324}
@media (prefers-color-scheme:dark){:root:where(:not([data-theme="light"])){color-scheme:dark;
--bg:#121212;--surface:#1b1b1b;--surface-2:#242424;--line:#303030;
--text:#efefef;--text-2:#a8a8a8;--text-3:#7a7a7a;--accent:#338ced;
--low:#6f8399;--info:#5a5a5a;--q-low:#56606b;--good-text:#3ccf55;--bad-text:#ff7b7b}}
:root[data-theme="dark"]{color-scheme:dark;
--bg:#121212;--surface:#1b1b1b;--surface-2:#242424;--line:#303030;
--text:#efefef;--text-2:#a8a8a8;--text-3:#7a7a7a;--accent:#338ced;
--low:#6f8399;--info:#5a5a5a;--q-low:#56606b;--good-text:#3ccf55;--bad-text:#ff7b7b}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:14px/1.5 ui-sans-serif,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
.wrap{max-width:1180px;margin:0 auto;padding:28px 24px 64px}
header{display:flex;justify-content:space-between;gap:16px;align-items:flex-start;margin-bottom:22px}
.brand{font-weight:700;letter-spacing:-.01em;font-size:13px;color:var(--text-2);text-transform:uppercase}
h1{font-size:26px;line-height:1.2;margin:4px 0 6px;letter-spacing:-.02em}
h2{font-size:16px;margin:0 0 4px}
.sub{color:var(--text-2);font-size:13px}
.sub span+span::before{content:"·";margin:0 7px;color:var(--text-3)}
button.theme{background:var(--surface);border:1px solid var(--line);color:var(--text-2);
border-radius:8px;padding:6px 10px;cursor:pointer;font:inherit;font-size:12px}
.grid{display:grid;gap:14px}
.kpis{grid-template-columns:repeat(4,1fr);margin-bottom:14px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:16px 18px}
.kpi .v{font-size:32px;font-weight:650;letter-spacing:-.02em;line-height:1.1;font-variant-numeric:tabular-nums}
.kpi .l{color:var(--text-2);font-size:13px;margin-top:4px}
.kpi .h{color:var(--text-3);font-size:12px;margin-top:2px}
.dot{display:inline-block;width:9px;height:9px;border-radius:3px;margin-right:6px;vertical-align:0}
.two{grid-template-columns:1fr 1fr;margin-bottom:14px}
.card .desc{color:var(--text-2);font-size:12.5px;margin:0 0 14px}
.stack{display:flex;height:28px;border-radius:6px;overflow:hidden;gap:2px;background:var(--surface)}
.stack div{min-width:3px;cursor:default}
.stack div:first-child{border-radius:6px 0 0 6px}.stack div:last-child{border-radius:0 6px 6px 0}
.legend{display:flex;flex-wrap:wrap;gap:6px 16px;margin-top:10px;font-size:12.5px;color:var(--text-2)}
.legend b{color:var(--text);font-weight:600;font-variant-numeric:tabular-nums;margin-left:4px}
.bars{display:grid;grid-template-columns:minmax(140px,48%) 1fr auto;gap:7px 10px;align-items:center;font-size:12.5px}
.bars .lab{color:var(--text-2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bars .track{height:12px;position:relative}
.bars .fill{height:12px;border-radius:0 4px 4px 0;background:var(--accent);min-width:3px}
.bars .num{font-variant-numeric:tabular-nums;color:var(--text);text-align:right}
.empty{color:var(--text-3);font-size:13px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;font-weight:600;color:var(--text-2);font-size:12px;padding:8px 10px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
tr:last-child td{border-bottom:0}
.pill{display:inline-flex;align-items:center;gap:5px;border-radius:999px;padding:1px 9px 1px 7px;font-size:12px;
white-space:nowrap;background:var(--surface-2);color:var(--text)}
.pill i{width:8px;height:8px;border-radius:50%;display:inline-block}
.ok{color:var(--good-text);font-weight:600}.bad{color:var(--bad-text);font-weight:600}
td .ok,td .bad{white-space:nowrap}.na{color:var(--text-3)}
.section{margin:26px 0 10px;display:flex;justify-content:space-between;align-items:baseline;gap:12px}
.filters{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px}
.chip{border:1px solid var(--line);background:var(--surface);color:var(--text-2);border-radius:999px;
padding:4px 11px;font:inherit;font-size:12.5px;cursor:pointer;display:inline-flex;align-items:center;gap:6px}
.chip[hidden]{display:none}
.chip[aria-pressed="true"]{border-color:var(--text);color:var(--text);background:var(--surface-2)}
.chip .c{font-variant-numeric:tabular-nums;color:var(--text-3)}
input.search{flex:1;min-width:200px;border:1px solid var(--line);background:var(--surface);color:var(--text);
border-radius:8px;padding:6px 10px;font:inherit;font-size:13px}
.sep{width:1px;height:20px;background:var(--line);margin:0 4px}
.flist .row{display:grid;grid-template-columns:92px 112px 1fr minmax(160px,28%);gap:12px;padding:11px 14px;
border-bottom:1px solid var(--line);cursor:pointer;align-items:start}
.flist .row:hover{background:var(--surface-2)}
.flist .row:last-child{border-bottom:0}
.flist .t{font-weight:550}.flist .m{color:var(--text-3);font-size:12px;margin-top:2px}
.flist .w{color:var(--text-2);font-size:12.5px;overflow-wrap:anywhere}
.detail{display:none;padding:4px 14px 16px 14px;border-bottom:1px solid var(--line);background:var(--surface-2)}
.detail.open{display:block}
.detail p{margin:10px 0 0;max-width:880px}
.detail .k{font-weight:600;color:var(--text)}
.ev{margin-top:10px;border:1px solid var(--line);border-radius:8px;background:var(--surface);overflow:hidden}
.ev div{padding:6px 10px;border-bottom:1px solid var(--line);overflow-wrap:anywhere}
.ev div:last-child{border-bottom:0}
.ev .ln{color:var(--text-3);display:inline-block;min-width:64px;margin-right:10px}
.ev .cmd{color:var(--text-2)}
.tag{font-size:11px;border-radius:4px;padding:0 6px;margin-left:6px;vertical-align:1px;border:1px solid var(--line);color:var(--text-2)}
.tag.new{border-color:var(--crit);color:var(--bad-text)}
.count{color:var(--text-3);font-size:12.5px}
.use{margin:2px 0}.why{color:var(--text-3);font-size:12px;margin-left:8px}
.allclear{display:flex;gap:16px;align-items:flex-start;margin-bottom:14px}
.allclear .mark{flex:none;width:40px;height:40px;border-radius:50%;background:var(--q-none);color:#fff;
display:flex;align-items:center;justify-content:center;font-size:22px;font-weight:700}
.allclear h2{font-size:18px;margin:2px 0 6px}.allclear p{margin:4px 0;color:var(--text-2);max-width:820px}
.cov{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:10px;margin-bottom:14px}
.cov .card{padding:12px 14px}
.cov .st{font-weight:600;display:flex;gap:7px;align-items:center}
.cov .ic{width:18px;height:18px;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;
font-size:11px;font-weight:700;color:#fff;flex:none}
.cov .done .ic{background:var(--q-none)}.cov .skipped .ic{background:var(--text-3)}.cov .failed .ic{background:var(--crit)}
.cov .d{color:var(--text-2);font-size:12.5px;margin-top:4px;overflow-wrap:anywhere}
.foot{margin-top:28px;color:var(--text-3);font-size:12px}
.foot li{margin:3px 0}
.tip{position:fixed;pointer-events:none;background:var(--text);color:var(--bg);font-size:12px;
padding:5px 8px;border-radius:6px;opacity:0;transition:opacity .08s;z-index:9;max-width:320px}
.err{border-left:3px solid var(--crit);padding:8px 12px;background:var(--surface);margin-bottom:10px;border-radius:6px}
@media (max-width:860px){.kpis{grid-template-columns:repeat(2,1fr)}.two{grid-template-columns:1fr}
.flist .row{grid-template-columns:1fr 1fr}.flist .row>div:nth-child(n+3){grid-column:1/-1}}
@media print{.filters,button.theme{display:none}.detail{display:block}body{background:#fff}}
"""

_JS = r"""
(function(){
const D = JSON.parse(document.getElementById("shorcheck-data").textContent);
const SEV = ["critical","high","medium","low","info"];
const RISK = ["high","medium","low","none"];
const SEV_VAR = {critical:"--crit",high:"--high",medium:"--med",low:"--low",info:"--info"};
const RISK_VAR = {high:"--q-high",medium:"--q-med",low:"--q-low",none:"--q-none"};
const RISK_LABEL = {high:"high · key exchange, harvest now decrypt later",medium:"medium · signatures, certificates",
  low:"low · symmetric, hashes",none:"none · already post-quantum"};
const $ = (s, r) => (r || document).querySelector(s);
function el(tag, attrs, ...kids){
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null) continue;
    if (k === "class") n.className = v; else if (k === "style") n.setAttribute("style", v);
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v); else n.setAttribute(k, v);
  }
  for (const c of kids.flat(Infinity)) if (c != null && c !== false) n.append(c instanceof Node ? c : String(c));
  return n;
}
const tip = el("div", {class:"tip", role:"tooltip"}); document.body.append(tip);
function hover(node, text){
  node.addEventListener("mousemove", e => { tip.textContent = text; tip.style.opacity = 1;
    tip.style.left = Math.min(e.clientX + 12, innerWidth - 330) + "px"; tip.style.top = (e.clientY + 14) + "px"; });
  node.addEventListener("mouseleave", () => { tip.style.opacity = 0; });
  node.setAttribute("aria-label", text);
}
const pill = (value, varmap, text) => el("span", {class:"pill"}, el("i", {style:`background:var(${varmap[value]})`}), text || value);

// theme toggle
const tbtn = $("#theme");
tbtn.addEventListener("click", () => {
  const dark = matchMedia("(prefers-color-scheme: dark)").matches;
  const cur = document.documentElement.dataset.theme || (dark ? "dark" : "light");
  document.documentElement.dataset.theme = cur === "dark" ? "light" : "dark";
});

// header
$("#scan").textContent = D.scan_label;
$("#targets").textContent = D.repos && D.repos.length ? D.repos.map(r => r.name).join(", ") : D.targets.map(t => t.replace(/^(tls|ssh):\/\//, "").replace(/:443$/, "")).join(", ");
const sub = $("#meta");
sub.append(el("span", {}, `shorcheck ${D.version}`), el("span", {}, D.finished_at.replace("T"," ").replace("Z"," UTC")));
if (D.files_scanned) sub.append(el("span", {}, `${D.files_scanned} files scanned`));
if (D.dependencies && D.dependencies.packages) sub.append(el("span", {}, `${D.dependencies.packages} dependencies`));
if (D.regions && D.regions.length) sub.append(el("span", {}, `${D.regions.length} regions`));
if (D.repos) for (const r of D.repos) if (r.commit) sub.append(el("span", {class:"mono"}, `${r.name}@${r.commit}`));

for (const [k, v] of Object.entries(D.errors)) $("#errors").append(el("div", {class:"err"}, el("b", {}, "Could not scan "), el("code", {}, k), ": ", v));

// what was checked (project scans)
if (D.coverage) {
  const box = $("#coverage");
  const icon = {done:"✓", skipped:"–", failed:"!"};
  box.before(el("div", {class:"section", style:"margin-top:0"}, el("h2", {}, "What was checked")));
  for (const c of D.coverage) box.append(el("div", {class:`card ${c.status}`},
    el("div", {class:"st"}, el("span", {class:"ic", "aria-hidden":"true"}, icon[c.status] || "?"), c.check,
      el("span", {class:"count"}, c.status)),
    el("div", {class:"d"}, c.detail)));
} else $("#coverage").remove();

// KPIs
const counted = D.findings.filter(f => D.include_tests || !f.test);
const cnt = (arr, key) => arr.reduce((m, f) => (m[f[key]] = (m[f[key]] || 0) + 1, m), {});
const bySev = cnt(counted, "severity"), byRisk = cnt(counted, "risk");
const urgent = (bySev.critical || 0) + (bySev.high || 0);
const mix = D.crypto_mix, mixTotal = mix.high + mix.medium + mix.none;
function kpi(value, label, hint, dotVar){
  return el("div", {class:"card kpi"}, el("div", {class:"v"}, value),
    el("div", {class:"l"}, dotVar ? el("span", {class:"dot", style:`background:var(${dotVar})`}) : null, label),
    hint ? el("div", {class:"h"}, hint) : null);
}
const k = $("#kpis");
if (D.baseline) {
  const b = D.baseline;
  k.append(kpi(b.new + b.updated, "new or worse", "since the baseline", "--crit"),
    kpi(b.fixed.length, "fixed", "gone from a fully re-scanned scope", "--q-none"),
    kpi(b.unchanged, "unchanged", "already known"),
    kpi(D.counted, "findings in total", D.tests_excluded ? `+${D.tests_excluded} in test code, not counted` : null));
} else {
  k.append(kpi(D.counted, "findings", D.tests_excluded ? `+${D.tests_excluded} in test code, not counted` : `${D.assets} assets inventoried`),
    kpi(byRisk.high || 0, "harvest-now-decrypt-later", "classical key exchange: fix first", "--q-high"),
    kpi(urgent, "critical or high severity", "act on these this quarter", "--crit"));
  if (D.endpoints) {
    const pq = D.endpoints.filter(e => e.pq === "supported").length;
    k.append(kpi(`${pq}/${D.endpoints.length}`, "endpoints with PQ key exchange", "hybrid ML-KEM offered", "--q-none"));
  } else {
    const pct = mixTotal ? Math.round(100 * mix.none / mixTotal) : 0;
    k.append(mixTotal
      ? kpi(pct + "%", "public-key crypto already PQ", `${mix.none} of ${mixTotal} uses found`, "--q-none")
      : kpi("0", "public-key crypto uses", "nothing here for a quantum computer to break", "--q-none"));
  }
}

// nothing found: say so plainly instead of empty charts
const allClear = !D.baseline && D.counted === 0 && !Object.keys(D.errors).length;
if (allClear) {
  const langs = D.languages ? Object.entries(D.languages).map(([l, n]) => `${n} ${l}`).join(", ") : "";
  const done = (D.coverage || []).filter(c => c.status === "done").map(c => c.check.toLowerCase());
  const skipped = (D.coverage || []).filter(c => c.status !== "done").map(c => c.check.toLowerCase());
  const what = D.scan_type === "project"
    ? `No quantum-vulnerable or weak cryptography found in ${done.join(", ") || "what was checked"}.` +
      (skipped.length ? ` Not checked: ${skipped.join(", ")} (see “What was checked” above).` : "")
    : D.scan_type === "code"
    ? `shorcheck read ${D.files_scanned} files${langs ? " (" + langs + ")" : ""} and found no quantum-vulnerable or weak cryptography in production code.`
    : `No findings across ${D.assets} assets.`;
  const box = el("div", {class:"card allclear"}, el("div", {class:"mark", "aria-hidden":"true"}, "✓"),
    el("div", {}, el("h2", {}, "No findings"), el("p", {}, what),
      D.tests_excluded ? el("p", {}, `${D.tests_excluded} finding(s) in test code are not counted: click “include test code” below to see them.`) : null,
      D.inventory.length ? el("p", {}, "The inventory below lists the cryptography that was seen, and why each use is not a finding.") : null,
      D.scan_type === "code" ? el("p", {}, "Not covered by a code scan: TLS at the load balancer or ingress, cloud settings, and algorithms chosen at runtime. Run “shorcheck <folder>” (without “code”) to also check the hostnames the project serves and its AWS or Google Cloud account.") : null));
  $("#kpis").after(box);
  for (const id of ["#risk-chart", "#bars-chart"]) $(id).closest(".grid").remove();
}

// stacked bars
function stacked(target, data, order, varmap, labels){
  const total = order.reduce((s, x) => s + (data[x] || 0), 0);
  if (!total) { target.append(el("div", {class:"empty"}, "Nothing to show.")); return; }
  const bar = el("div", {class:"stack", role:"img"});
  for (const x of order) { const n = data[x] || 0; if (!n) continue;
    const seg = el("div", {style:`flex:${n};background:var(${varmap[x]})`});
    hover(seg, `${labels ? labels[x] : x}: ${n} (${Math.round(100*n/total)}%)`); bar.append(seg); }
  const lg = el("div", {class:"legend"});
  for (const x of order) lg.append(el("span", {}, el("span", {class:"dot", style:`background:var(${varmap[x]})`}), x, el("b", {}, data[x] || 0)));
  target.append(bar, lg);
}
if (!allClear) {
  stacked($("#risk-chart"), byRisk, RISK, RISK_VAR, RISK_LABEL);
  stacked($("#sev-chart"), bySev, SEV, SEV_VAR);
}
stacked($("#mix-chart"), mix, ["high","medium","none"], RISK_VAR, RISK_LABEL);
if (!mixTotal) $("#mix-card").remove();

function bars(target, pairs, max){
  if (!pairs.length) { target.append(el("div", {class:"empty"}, "Nothing to show.")); return; }
  const top = pairs[0][1], g = el("div", {class:"bars"});
  for (const [label, n] of pairs.slice(0, max || 8)) {
    const fill = el("div", {class:"fill", style:`width:${Math.max(2, 100*n/top)}%`});
    hover(fill, `${label}: ${n}`);
    g.append(el("div", {class:"lab", title:label}, label), el("div", {class:"track"}, fill), el("div", {class:"num"}, n));
  }
  target.append(g);
}
const sortPairs = o => Object.entries(o).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
if (allClear) { /* no charts */ } else if (D.scan_type === "project") {
  $("#bars-title").textContent = "Top issues";
  $("#bars-desc").textContent = "Findings grouped by rule.";
  bars($("#bars-chart"), sortPairs(counted.reduce((m, f) => (m[f.title] = (m[f.title]||0)+1, m), {})));
  $("#bars2-title").textContent = "By source";
  bars($("#bars2-chart"), sortPairs(cnt(counted, "source")));
} else if (D.scan_type === "code") {
  $("#bars-title").textContent = "Algorithms found";
  $("#bars-desc").textContent = "Findings by the algorithm they flag (production code).";
  bars($("#bars-chart"), sortPairs(cnt(counted.filter(f => f.algorithm), "algorithm")));
  $("#bars2-title").textContent = "Files with the most findings";
  bars($("#bars2-chart"), sortPairs(counted.reduce((m, f) => { const p = f.where.split(":")[0]; m[p] = (m[p]||0)+1; return m; }, {})));
} else {
  $("#bars-title").textContent = "Top issues";
  $("#bars-desc").textContent = "Findings grouped by rule.";
  bars($("#bars-chart"), sortPairs(counted.reduce((m, f) => (m[f.title] = (m[f.title]||0)+1, m), {})));
  $("#bars2-title").textContent = "By owner";
  bars($("#bars2-chart"), sortPairs(cnt(counted, "owner")));
}

// endpoint / policy matrix
function status(v, label, goodWhen){
  if (v == null || v === "error") return el("span", {class:"na"}, label || "n/a");
  const good = goodWhen.includes(v);
  return el("span", {class: good ? "ok" : "bad"}, (good ? "✓ " : "✗ ") + (label || v).replace(/\*/g, ""));
}
// "TLS 1.2", "TLSv1.2", "TLS_1_2", "TLS1.2" ... -> true for 1.2 and newer
const modernTls = v => { const m = String(v || "").match(/1[._ ]?(\d)/); return !!m && +m[1] >= 2; };
const mx = $("#matrix");
if (D.endpoints && D.endpoints.length) {
  $("#matrix-title").textContent = "Endpoints at a glance";
  const t = el("table", {}, el("thead", {}, el("tr", {}, ["Endpoint","PQ key exchange","TLS 1.0","TLS 1.1","RSA key exchange","Certificate","DNSSEC","Findings"].map(h => el("th", {}, h)))));
  const tb = el("tbody");
  for (const e of D.endpoints) {
    const L = e.labels || {};
    tb.append(el("tr", {},
      el("td", {}, el("b", {}, e.name), el("div", {class:"count"}, e.protocol)),
      el("td", {}, status(e.pq, e.pq === "supported" ? (e.detail || "yes") : L.pq, ["supported"])),
      el("td", {}, e.protocol === "TLS" ? status(e.tls10, L.tls10, ["rejected"]) : el("span",{class:"na"},"–")),
      el("td", {}, e.protocol === "TLS" ? status(e.tls11, L.tls11, ["rejected"]) : el("span",{class:"na"},"–")),
      el("td", {}, e.protocol === "TLS" ? status(e.rsa_kex, L.rsa_kex, ["rejected"]) : el("span",{class:"na"},"–")),
      el("td", {class:"mono"}, e.cert || e.hostkeys || "–"),
      el("td", {}, e.protocol === "TLS" ? status(e.dnssec, L.dnssec, ["signed"]) : el("span",{class:"na"},"–")),
      el("td", {}, e.findings)));
  }
  t.append(tb); mx.append(t);
} else { $("#matrix-section").remove(); }
const px = $("#policies");
if (D.policies && D.policies.length) {
  $("#policies-title").textContent = "Cloud TLS policies";
  const t = el("table", {}, el("thead", {}, el("tr", {}, ["Policy","Service","Region","Min TLS","PQ key exchange","Used by","Findings"].map(h => el("th", {}, h)))));
  const tb = el("tbody");
  for (const p of D.policies) tb.append(el("tr", {},
    el("td", {class:"mono"}, p.name), el("td", {}, p.service), el("td", {}, p.region || "global"),
    el("td", {}, status(modernTls(p.min_tls) ? "ok" : p.min_tls, p.min_tls || "?", ["ok"])),
    el("td", {}, p.pq === true ? status("y","yes",["y"]) : p.pq === false ? status("n","no",["y"]) : el("span",{class:"na"},"unknown")),
    el("td", {}, p.used_by), el("td", {}, p.findings)));
  t.append(tb); px.append(t);
} else { $("#policies-section").remove(); }

// baseline fixed list
if (D.baseline && D.baseline.fixed.length) {
  const box = $("#fixed");
  box.append(el("h2", {}, `Fixed since the baseline (${D.baseline.fixed.length})`));
  const ul = el("ul"); for (const x of D.baseline.fixed) ul.append(el("li", {}, x.title, " ", el("code", {}, x.subject)));
  box.append(ul);
} else $("#fixed").remove();

// findings list with filters
const state = {sev: new Set(), risk: new Set(), src: new Set(), q: "", tests: D.include_tests, onlyNew: false};
const fbox = $("#filters"), list = $("#flist"), shown = $("#shown");
function chipRow(values, key, varmap, countOf){
  for (const v of values) { const n = countOf[v] || 0; if (!n) continue;
    const c = el("button", {class:"chip", "aria-pressed":"false", type:"button", "data-key":key, "data-v":v}, el("span", {class:"dot", style:`background:var(${varmap[v]})`}), v, el("span", {class:"c"}, n));
    c.addEventListener("click", () => { state[key].has(v) ? state[key].delete(v) : state[key].add(v); c.setAttribute("aria-pressed", state[key].has(v)); draw(); });
    fbox.append(c); }
}
const allSev = cnt(D.findings, "severity"), allRisk = cnt(D.findings, "risk"), allSrc = cnt(D.findings.filter(f => f.source), "source");
const SRC_VAR = {}; for (const k of Object.keys(allSrc)) SRC_VAR[k] = "--text-3";
function recount(){
  const pool = D.findings.filter(f => state.tests || !f.test);
  const by = {sev: cnt(pool, "severity"), risk: cnt(pool, "risk"), src: cnt(pool, "source")};
  for (const c of fbox.querySelectorAll("button[data-key]")) {
    const n = by[c.dataset.key][c.dataset.v] || 0;
    $(".c", c).textContent = n;
    c.hidden = !n && !state[c.dataset.key].has(c.dataset.v);
  }
}
fbox.append(el("span", {class:"count"}, "Severity"));
chipRow(SEV, "sev", SEV_VAR, allSev);
fbox.append(el("span", {class:"sep"}), el("span", {class:"count"}, "Quantum risk"));
chipRow(RISK, "risk", RISK_VAR, allRisk);
if (Object.keys(allSrc).length > 1) { fbox.append(el("span", {class:"sep"}), el("span", {class:"count"}, "Source"));
  chipRow(Object.keys(allSrc).sort(), "src", SRC_VAR, allSrc); }
if (D.tests_excluded) { fbox.append(el("span", {class:"sep"}));
  const c = el("button", {class:"chip", type:"button", "aria-pressed":String(state.tests)}, "include test code", el("span", {class:"c"}, D.tests_excluded));
  c.addEventListener("click", () => { state.tests = !state.tests; c.setAttribute("aria-pressed", state.tests); draw(); }); fbox.append(c); }
if (D.baseline) { fbox.append(el("span", {class:"sep"}));
  const c = el("button", {class:"chip", type:"button", "aria-pressed":"false"}, "only new or worse");
  c.addEventListener("click", () => { state.onlyNew = !state.onlyNew; c.setAttribute("aria-pressed", state.onlyNew); draw(); }); fbox.append(c); }
const search = el("input", {class:"search", type:"search", placeholder:"Search rule, file, algorithm, owner…"});
search.addEventListener("input", () => { state.q = search.value.toLowerCase(); draw(); });
fbox.append(search);

function detail(f){
  const d = el("div", {class:"detail"});
  d.append(el("p", {}, f.description), el("p", {}, el("span", {class:"k"}, "Recommendation: "), f.recommendation),
    el("p", {class:"count"}, `Owner: ${f.owner} [${f.owner_kind}] · Asset: ${f.asset}`));
  const ev = el("div", {class:"ev"});
  for (const e of f.evidence) {
    if (e.snippet != null) ev.append(el("div", {class:"mono"}, el("span", {class:"ln"}, "line " + e.line), e.snippet, e.note ? el("span", {class:"count"}, "  (" + e.note + ")") : null));
    else ev.append(el("div", {class:"mono"}, el("span", {class:"ln"}, e.method), Object.entries(e.facts || {}).map(([k, v]) => `${k}=${v}`).join("  ")));
    if (e.error) ev.append(el("div", {class:"bad"}, e.error));
  }
  if (f.more_evidence) ev.append(el("div", {class:"count"}, `… ${f.more_evidence} more (see the JSON output)`));
  const cmd = f.evidence.find(e => e.command);
  if (cmd) ev.append(el("div", {class:"mono cmd"}, el("span", {class:"ln"}, "reproduce"), cmd.command));
  d.append(ev);
  return d;
}
function draw(){
  recount();
  list.replaceChildren();
  const rows = D.findings.filter(f =>
    (state.tests || !f.test) &&
    (!state.sev.size || state.sev.has(f.severity)) &&
    (!state.risk.size || state.risk.has(f.risk)) &&
    (!state.src.size || state.src.has(f.source)) &&
    (!state.onlyNew || f.baseline === "new" || f.baseline === "updated") &&
    (!state.q || [f.rule, f.title, f.where, f.algorithm, f.owner, f.asset, f.source].join(" ").toLowerCase().includes(state.q)));
  rows.sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity) || RISK.indexOf(a.risk) - RISK.indexOf(b.risk) || a.n - b.n);
  shown.textContent = `${rows.length} shown`;
  if (!rows.length) {
    const msg = D.findings.length ? "No findings match these filters." : "No findings.";
    list.append(el("div", {class:"row empty", style:"cursor:default"}, msg)); return;
  }
  for (const f of rows) {
    const tags = [];
    if (f.source) tags.push(el("span", {class:"tag"}, f.source));
    if (f.baseline === "new") tags.push(el("span", {class:"tag new"}, "new"));
    if (f.baseline === "updated") tags.push(el("span", {class:"tag new"}, "worse"));
    if (f.test) tags.push(el("span", {class:"tag"}, "test"));
    else if (f.kind && f.kind !== "production") tags.push(el("span", {class:"tag"}, f.kind));
    const d = detail(f);
    const row = el("div", {class:"row", tabindex:"0", role:"button", "aria-expanded":"false"},
      el("div", {}, pill(f.severity, SEV_VAR)),
      el("div", {}, pill(f.risk, RISK_VAR, "Q " + f.risk)),
      el("div", {}, el("div", {class:"t"}, f.title, tags), el("div", {class:"m mono"}, f.rule)),
      el("div", {class:"w mono"}, f.where));
    const toggle = () => { d.classList.toggle("open"); row.setAttribute("aria-expanded", d.classList.contains("open")); };
    row.addEventListener("click", toggle);
    row.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } });
    list.append(row, d);
  }
}
draw();

// inventory
if (D.inventory.length) {
  const t = el("table", {}, el("thead", {}, el("tr", {}, ["Asset","Type","Algorithms","Owner","Findings"].map(h => el("th", {}, h)))));
  const tb = el("tbody");
  for (const a of D.inventory) tb.append(el("tr", {},
    el("td", {class:"mono", style:"overflow-wrap:anywhere;min-width:220px;max-width:420px"}, a.name), el("td", {}, a.type),
    el("td", {}, a.uses.map(([alg, r, why]) => { const p = pill(r, RISK_VAR, alg); hover(p, `${alg}: quantum risk ${r}`);
      return why ? el("div", {class:"use"}, p, el("span", {class:"why"}, "no finding: " + why)) : [p, " "]; })),
    el("td", {class:"count"}, a.owner), el("td", {}, a.findings)));
  t.append(tb); $("#inventory").append(t);
  $("#inv-count").textContent = `${D.inventory.length} assets`;
} else $("#inventory-section").remove();

// footer
const foot = $("#limits");
if (D.limitations.length || D.notes.length) {
  foot.append(el("b", {}, "Limitations and notes"));
  const ul = el("ul"); for (const x of D.limitations.concat(D.notes)) ul.append(el("li", {}, x)); foot.append(ul);
}
})();
"""

_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<title>{{TITLE}}</title>
<style>{{CSS}}</style>
</head>
<body>
<div class="wrap">
<header>
  <div>
    <div class="brand">shorcheck · post-quantum crypto inventory</div>
    <h1><span id="scan"></span>: <span id="targets"></span></h1>
    <div class="sub" id="meta"></div>
  </div>
  <button class="theme" id="theme" type="button">Light / dark</button>
</header>
<div id="errors"></div>
<div class="cov" id="coverage" aria-label="What was checked"></div>
<div class="grid kpis" id="kpis"></div>
<div class="grid two">
  <div class="card"><h2>Findings by quantum risk</h2>
    <p class="desc">High means classical key exchange: traffic recorded today can be decrypted later.</p>
    <div id="risk-chart"></div></div>
  <div class="card"><h2>Findings by severity</h2>
    <p class="desc">How urgently to act, counting classical weaknesses too (old TLS, MD5, keys in git).</p>
    <div id="sev-chart"></div></div>
</div>
<div class="grid two">
  <div class="card"><h2 id="bars-title"></h2><p class="desc" id="bars-desc"></p><div id="bars-chart"></div></div>
  <div class="card"><h2 id="bars2-title"></h2><p class="desc">&nbsp;</p><div id="bars2-chart"></div></div>
</div>
<div class="card" id="mix-card" style="margin-bottom:14px"><h2>Public-key crypto inventory</h2>
  <p class="desc">Every public-key algorithm use found, by quantum risk: red breaks first, green is already post-quantum.</p>
  <div id="mix-chart"></div></div>
<div id="matrix-section"><div class="section"><h2 id="matrix-title"></h2></div><div class="card" id="matrix" style="padding:4px 8px;overflow-x:auto"></div></div>
<div id="policies-section"><div class="section"><h2 id="policies-title"></h2></div><div class="card" id="policies" style="padding:4px 8px;overflow-x:auto"></div></div>
<div class="card" id="fixed" style="margin-top:14px"></div>
<div class="section"><h2>Findings</h2><span class="count" id="shown"></span></div>
<div class="filters" id="filters"></div>
<div class="card flist" id="flist" style="padding:0;overflow:hidden"></div>
<div id="inventory-section"><div class="section"><h2>Inventory</h2><span class="count" id="inv-count"></span></div>
<div class="card" id="inventory" style="padding:4px 8px;overflow-x:auto"></div></div>
<div class="foot" id="limits"></div>
<div class="foot">Generated by shorcheck. Only metadata is shown: algorithms, locations and short redacted snippets, never key material.</div>
</div>
<script type="application/json" id="shorcheck-data">{{DATA}}</script>
<script>{{JS}}</script>
</body>
</html>
"""

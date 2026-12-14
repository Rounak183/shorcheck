import json

from shor_portero.inventory import default_owner, dns_asset, tls_assets
from shor_portero.model import ScanResult
from shor_portero.report import render_json, render_markdown
from shor_portero.rules import evaluate


def make_result(make_tls_probe, make_evidence):
    assets = tls_assets(make_tls_probe("good.test"), default_owner("good.test", None))
    assets += tls_assets(
        make_tls_probe("bad.test", pq="not_supported", tls10="accepted"),
        default_owner("bad.test", "platform-team"),
    )
    failed = make_tls_probe("down.test", pq="error")
    failed.checks["tls-pq-hybrid"].ok = False
    failed.checks["tls-pq-hybrid"].error = "TimeoutError: timed out"
    assets += tls_assets(failed, default_owner("down.test", None))
    assets.append(
        dns_asset(
            make_evidence(
                "dnssec",
                "bad.test",
                "unsigned",
                zone="bad.test.",
                parent_zone="test.",
                zone_dnskey_count=0,
                zone_ds_count=0,
                dnskey_algorithms=[],
            ),
            default_owner("bad.test", "platform-team"),
        )
    )
    return ScanResult(
        tool="shor-portero",
        version="0.0.0",
        started_at="t0",
        finished_at="t1",
        targets=["tls://good.test:443", "tls://bad.test:443", "tls://down.test:443"],
        environment={"local_openssl": "OpenSSL 3.0.13"},
        assets=assets,
        findings=evaluate(assets),
    )


def test_markdown(make_tls_probe, make_evidence):
    md = render_markdown(make_result(make_tls_probe, make_evidence))
    for section in (
        "# shor-portero report",
        "## Summary",
        "## Findings",
        "## Evidence",
        "## Could not test",
    ):
        assert section in md
    summary = md.split("## Findings")[0]
    good = next(line for line in summary.splitlines() if line.startswith("| good.test:443"))
    bad = next(line for line in summary.splitlines() if line.startswith("| bad.test:443"))
    assert "| yes |" in good
    assert "| **no** |" in bad and "**accepted**" in bad and "**unsigned**" in bad
    assert "PQC-TLS-KEX-001" in md and "platform-team" in md
    assert "**Recommendation:**" in md
    assert "Reproduce: `openssl s_client" in md
    assert "`tls:down.test:443` / `tls-pq-hybrid`: TimeoutError" in md


def test_json_roundtrip(make_tls_probe, make_evidence):
    result = make_result(make_tls_probe, make_evidence)
    data = json.loads(render_json(result))
    assert data["tool"] == "shor-portero"
    assert {a["type"] for a in data["assets"]} == {"endpoint", "certificate", "dns-zone"}
    f = data["findings"][0]
    assert set(f) >= {"rule_id", "severity", "quantum_risk", "owner", "evidence", "recommendation"}
    assert f["evidence"][0]["timestamp"] and f["evidence"][0]["method"]

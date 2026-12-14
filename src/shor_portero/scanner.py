"""Run the probes for a set of targets and assemble a ScanResult."""

from __future__ import annotations

import platform
import ssl
from concurrent.futures import ThreadPoolExecutor

from . import __version__
from .inventory import default_owner, dns_asset, ssh_asset, tls_assets
from .model import Asset, ScanResult, utc_now
from .probes.dnssec import check_dnssec
from .probes.ssh import probe_ssh
from .probes.tls import probe_tls
from .rules import evaluate


def parse_target(text: str, default_port: int) -> tuple[str, int]:
    """``host``, ``host:port`` or ``[v6addr]:port`` -> (host, port)."""
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else default_port
    if text.count(":") == 1:
        host, port = text.split(":")
        return host, int(port)
    return text, default_port


def scan(
    tls_targets: list[tuple[str, int]],
    ssh_targets: list[tuple[str, int]] | None = None,
    *,
    dns: bool = True,
    owner: str | None = None,
    timeout: float = 5.0,
    workers: int = 8,
) -> ScanResult:
    ssh_targets = ssh_targets or []
    started = utc_now()
    dns_hosts = list(dict.fromkeys(h for h, _ in tls_targets + ssh_targets)) if dns else []

    with ThreadPoolExecutor(max_workers=workers) as pool:
        tls_jobs = [pool.submit(probe_tls, h, p, timeout) for h, p in tls_targets]
        ssh_jobs = [(h, p, pool.submit(probe_ssh, h, p, timeout)) for h, p in ssh_targets]
        dns_jobs = [(h, pool.submit(check_dnssec, h, timeout)) for h in dns_hosts]

        assets: list[Asset] = []
        for job in tls_jobs:
            probe = job.result()
            assets += tls_assets(probe, default_owner(probe.host, owner))
        for host, port, job in ssh_jobs:
            assets.append(ssh_asset(host, port, job.result(), default_owner(host, owner)))
        seen_zones: set[str] = set()
        for host, job in dns_jobs:
            asset = dns_asset(job.result(), default_owner(host, owner))
            if asset.id not in seen_zones:
                seen_zones.add(asset.id)
                assets.append(asset)

    return ScanResult(
        tool="shor-portero",
        version=__version__,
        started_at=started,
        finished_at=utc_now(),
        targets=[f"tls://{h}:{p}" for h, p in tls_targets]
        + [f"ssh://{h}:{p}" for h, p in ssh_targets],
        environment={
            "python": platform.python_version(),
            "local_openssl": ssl.OPENSSL_VERSION,
            "note": "post-quantum and legacy TLS checks use hand-built ClientHellos and do "
            "not depend on the local OpenSSL",
        },
        assets=assets,
        findings=evaluate(assets),
    )

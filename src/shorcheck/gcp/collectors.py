"""Collectors: read one Google Cloud project's crypto configuration into inventory assets.

Each collector lists one kind of resource with read-only API calls and returns
assets. A collector that cannot run (API not enabled, no permission) does not
stop the others: its status is recorded on the project asset as evidence.

Only metadata is recorded: policy settings, algorithm names, key sizes, dates and
resource names. Certificates are parsed for their public metadata; no private
key, key material or secret is ever requested.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ..model import Asset, AssetType, CryptoUse, Evidence, Owner, Purpose, QuantumRisk, utc_now
from .client import ApiError, GcpClient

COMPUTE = "https://compute.googleapis.com/compute/v1"
CERTMGR = "https://certificatemanager.googleapis.com/v1"
SQLADMIN = "https://sqladmin.googleapis.com/v1"
KMS = "https://cloudkms.googleapis.com/v1"
IAM = "https://iam.googleapis.com/v1"
STORAGE = "https://storage.googleapis.com/storage/v1"
FIRESTORE = "https://firestore.googleapis.com/v1"
SPANNER = "https://spanner.googleapis.com/v1"
BIGTABLE = "https://bigtableadmin.googleapis.com/v2"
REDIS = "https://redis.googleapis.com/v1"
ALLOYDB = "https://alloydb.googleapis.com/v1"

# The read-only permissions the collectors need (also in the custom-role file).
PERMISSIONS = [
    "compute.sslPolicies.list",
    "compute.regionSslPolicies.list",
    "compute.targetHttpsProxies.list",
    "compute.regionTargetHttpsProxies.list",
    "compute.targetSslProxies.list",
    "compute.forwardingRules.list",
    "compute.globalForwardingRules.list",
    "compute.sslCertificates.list",
    "compute.regionSslCertificates.list",
    "certificatemanager.locations.list",
    "certificatemanager.certs.list",
    "cloudsql.instances.list",
    "cloudkms.locations.list",
    "cloudkms.keyRings.list",
    "cloudkms.cryptoKeys.list",
    "cloudkms.cryptoKeyVersions.list",
    "iam.serviceAccounts.list",
    "iam.serviceAccountKeys.list",
    "storage.buckets.list",
    "datastore.databases.list",
    "spanner.instances.list",
    "spanner.databases.list",
    "bigtable.instances.list",
    "bigtable.clusters.list",
    "redis.instances.list",
    "redis.clusters.list",
    "alloydb.clusters.list",
    "alloydb.instances.list",
]

# At most this many resources are read per collector (the rest are counted in a note).
CAP = 500

# What Google documents for the COMPATIBLE profile, which is also what a load
# balancer uses when no SSL policy is attached: TLS 1.0 and up, including RSA key
# exchange and 3DES suites.
# enabledFeatures of a COMPATIBLE policy as returned by the API (Dec 2026).
COMPATIBLE_FEATURES = [
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    "TLS_RSA_WITH_AES_128_CBC_SHA",
    "TLS_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_RSA_WITH_AES_256_CBC_SHA",
    "TLS_RSA_WITH_AES_256_GCM_SHA384",
]

DEFAULT_POLICY_NOTE = (
    "No SSL policy attached: Google Cloud applies its default policy (COMPATIBLE "
    "profile, minimum TLS 1.0), which allows RSA key exchange and 3DES suites."
)


@dataclass
class Context:
    client: GcpClient
    project: str
    owner: Owner
    ts: str = field(default_factory=utc_now)
    assets: list[Asset] = field(default_factory=list)
    status: dict[str, dict[str, Any]] = field(default_factory=dict)
    # resource URL / name -> asset id, to link frontends to policies and certificates
    index: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def pid(self, kind: str, name: str) -> str:
        return f"gcp:{self.project}:{kind}:{name}"

    def evidence(self, method: str, target: str, result: dict[str, Any], command: str) -> Evidence:
        return Evidence(
            method=method, target=target, timestamp=self.ts, result=result, command=command
        )


def _short(url: str) -> str:
    """``https://.../projects/p/regions/r/sslPolicies/x`` -> ``regions/r/sslPolicies/x``."""
    m = re.search(r"/projects/[^/]+/(.+)$", url or "")
    return m.group(1) if m else (url or "")


def _scope_suffix(url: str) -> str:
    m = re.search(r"/regions/([^/]+)/", url or "")
    return f" ({m.group(1)})" if m else ""


def _pem_to_der(pem: str) -> bytes | None:
    m = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", pem or "", re.S)
    if not m:
        return None
    try:
        return base64.b64decode("".join(m.group(1).split()))
    except ValueError:
        return None


def certificate_asset(
    ctx: Context, asset_id: str, pem: str, ev: Evidence, extra: dict[str, Any]
) -> Asset | None:
    """A CERTIFICATE asset (same shape as the endpoint scanner's) from a PEM chain."""
    from ..probes.tls import describe_certificate

    der = _pem_to_der(pem)
    if not der:
        return None
    try:
        cert = describe_certificate(der)
    except Exception:  # unparseable certificate: skip it, the status says why
        return None
    ev.result["certificate"] = {
        k: cert[k]
        for k in (
            "subject",
            "issuer",
            "not_after",
            "public_key_type",
            "public_key_size",
            "public_key_params",
            "signature_algorithm",
            "san_dns_count",
            "sha256_fingerprint",
        )
    }
    asset = Asset(
        id=asset_id,
        type=AssetType.CERTIFICATE,
        name=cert["subject"] or extra.get("resource", asset_id),
        owner=ctx.owner,
        evidence=[ev],
        properties={
            "issuer": cert["issuer"],
            "not_after": cert["not_after"],
            "verified": None,  # not checked against a trust store: we read config, not traffic
            **extra,
        },
    )
    asset.crypto_uses = [
        CryptoUse(
            algorithm=cert["public_key_type"],
            purpose=Purpose.CERTIFICATE,
            protocol="X.509",
            key_size=cert["public_key_size"],
            parameters=cert["public_key_params"],
            quantum_risk=QuantumRisk.MEDIUM,
            evidence=[ev],
        ),
        CryptoUse(
            algorithm=cert["signature_algorithm"],
            purpose=Purpose.SIGNATURE,
            protocol="X.509",
            quantum_risk=QuantumRisk.MEDIUM,
            evidence=[ev],
        ),
    ]
    return asset


# --------------------------------------------------------------------------- SSL policies


_TLS_RANK = {"TLS_1_0": 0, "TLS_1_1": 1, "TLS_1_2": 2, "TLS_1_3": 3}


def _policy_asset(
    ctx: Context, asset_id: str, name: str, policy: dict[str, Any], ev: Evidence, default: bool
) -> Asset:
    min_tls = policy.get("minTlsVersion", "TLS_1_0")
    profile = policy.get("profile", "COMPATIBLE")
    features = policy.get("enabledFeatures") or policy.get("customFeatures") or []
    if not features and (default or profile == "COMPATIBLE"):
        features = COMPATIBLE_FEATURES
    rsa_kex = [f for f in features if f.startswith("TLS_RSA_")]
    tdes = [f for f in features if "3DES" in f]
    asset = Asset(
        id=asset_id,
        type=AssetType.TLS_POLICY,
        name=name,
        owner=ctx.owner,
        evidence=[ev],
        properties={
            "project": ctx.project,
            "profile": profile,
            "min_tls_version": min_tls,
            "enabled_features": features,
            "rsa_key_exchange_suites": rsa_kex,
            "triple_des_suites": tdes,
            "implicit_default": default,
            "used_by": [],
        },
    )
    asset.crypto_uses.append(
        CryptoUse(
            algorithm=min_tls.replace("TLS_", "TLS ").replace("_", "."),
            purpose=Purpose.PROTOCOL,
            protocol="TLS",
            parameters={"role": "minimum version", "profile": profile},
            quantum_risk=QuantumRisk.HIGH if _TLS_RANK.get(min_tls, 2) < 2 else QuantumRisk.LOW,
            evidence=[ev],
        )
    )
    if rsa_kex:
        asset.crypto_uses.append(
            CryptoUse(
                algorithm="RSA key transport",
                purpose=Purpose.KEY_EXCHANGE,
                protocol="TLSv1.2",
                parameters={"suites": rsa_kex},
                quantum_risk=QuantumRisk.HIGH,
                evidence=[ev],
            )
        )
    if tdes:
        asset.crypto_uses.append(
            CryptoUse(
                algorithm="3DES",
                purpose=Purpose.SYMMETRIC,
                protocol="TLS",
                key_size=112,
                parameters={"suites": tdes},
                quantum_risk=QuantumRisk.LOW,
                evidence=[ev],
            )
        )
    return asset


def collect_load_balancers(ctx: Context) -> int:
    """SSL policies, target HTTPS/SSL proxies, forwarding rules and their certificates."""
    c, p = ctx.client, ctx.project
    n = 0
    policies: dict[str, Asset] = {}
    for _scope, pol in c.aggregated(
        f"{COMPUTE}/projects/{p}/aggregated/sslPolicies", "sslPolicies"
    ):
        url = pol.get("selfLink", "")
        if not pol.get("enabledFeatures") and url:
            # The aggregated list leaves enabledFeatures out; a GET has them.
            pol = {**pol, **c.get(url)}
        name = pol["name"] + _scope_suffix(url)
        ev = ctx.evidence(
            "gcp:compute.sslPolicies.aggregatedList",
            _short(url),
            {
                "status": "ok",
                "profile": pol.get("profile"),
                "minTlsVersion": pol.get("minTlsVersion"),
                "enabledFeatures": pol.get("enabledFeatures", []),
                "customFeatures": pol.get("customFeatures", []),
            },
            f"gcloud compute ssl-policies describe {pol['name']} --project {p} --format=json",
        )
        asset = _policy_asset(ctx, ctx.pid("sslPolicy", _short(url)), name, pol, ev, False)
        policies[url] = asset
        ctx.index[url] = asset.id
        n += 1

    certs: dict[str, Asset | None] = {}
    for _scope, cert in c.aggregated(
        f"{COMPUTE}/projects/{p}/aggregated/sslCertificates", "sslCertificates"
    ):
        url = cert.get("selfLink", "")
        ev = ctx.evidence(
            "gcp:compute.sslCertificates.aggregatedList",
            _short(url),
            {
                "status": "ok",
                "type": cert.get("type"),
                "expireTime": cert.get("expireTime"),
                "domains": (cert.get("managed") or {}).get("domains")
                or cert.get("subjectAlternativeNames", [])[:10],
                "managed_status": (cert.get("managed") or {}).get("status"),
            },
            f"gcloud compute ssl-certificates describe {cert['name']} --project {p} --format=json",
        )
        asset = certificate_asset(
            ctx,
            ctx.pid("sslCertificate", _short(url)),
            cert.get("certificate", ""),
            ev,
            {
                "project": p,
                "resource": cert["name"] + _scope_suffix(url),
                "source": "compute ssl certificate",
                "managed_by": "Google (managed)" if cert.get("type") == "MANAGED" else "you",
                "used_by": [],
            },
        )
        certs[url] = asset
        if asset:
            ctx.index[url] = asset.id
            ctx.assets.append(asset)
            n += 1

    proxies: dict[str, dict[str, Any]] = {}
    for _scope, px in c.aggregated(
        f"{COMPUTE}/projects/{p}/aggregated/targetHttpsProxies", "targetHttpsProxies"
    ):
        proxies[px["selfLink"]] = {**px, "_kind": "HTTPS"}
    for px in c.list_all(f"{COMPUTE}/projects/{p}/global/targetSslProxies", "items"):
        proxies[px["selfLink"]] = {**px, "_kind": "SSL"}

    default_policy: Asset | None = None
    for _scope, fr in c.aggregated(
        f"{COMPUTE}/projects/{p}/aggregated/forwardingRules", "forwardingRules"
    ):
        px = proxies.get(fr.get("target", ""))
        if not px:
            continue  # not a TLS-terminating load balancer
        port = fr.get("portRange", "").split("-")[0] or "443"
        ip = fr.get("IPAddress", "")
        scheme = fr.get("loadBalancingScheme", "")
        policy_url = px.get("sslPolicy", "")
        if policy_url and policy_url in policies:
            policy = policies[policy_url]
        else:
            if default_policy is None:
                ev = ctx.evidence(
                    "gcp:compute.targetHttpsProxies.aggregatedList",
                    f"projects/{p}",
                    {"status": "ok", "note": DEFAULT_POLICY_NOTE},
                    f"gcloud compute target-https-proxies list --project {p} "
                    "--format='table(name,sslPolicy)'",
                )
                default_policy = _policy_asset(
                    ctx,
                    ctx.pid("sslPolicy", "(google-default)"),
                    "Google Cloud default SSL policy (none attached)",
                    {"profile": "COMPATIBLE", "minTlsVersion": "TLS_1_0"},
                    ev,
                    True,
                )
            policy = default_policy
        ev = ctx.evidence(
            "gcp:compute.forwardingRules.aggregatedList",
            _short(fr.get("selfLink", "")),
            {
                "status": "ok",
                "IPAddress": ip,
                "portRange": fr.get("portRange"),
                "loadBalancingScheme": scheme,
                "target": _short(px["selfLink"]),
                "sslPolicy": _short(policy_url) or None,
                "sslCertificates": [_short(u) for u in px.get("sslCertificates", [])],
                "certificateMap": px.get("certificateMap"),
            },
            f"gcloud compute forwarding-rules describe {fr['name']} --project {p} --format=json",
        )
        fe = Asset(
            id=ctx.pid("frontend", _short(fr.get("selfLink", fr["name"]))),
            type=AssetType.LB_FRONTEND,
            name=f"{fr['name']}{_scope_suffix(fr.get('selfLink', ''))} {ip}:{port}",
            owner=ctx.owner,
            evidence=[ev],
            properties={
                "project": p,
                "ip": ip,
                "port": port,
                "scheme": scheme,
                "proxy": f"{px['_kind']} proxy {px['name']}",
                "ssl_policy": policy.id,
                "certificates": [],
                "certificate_map": px.get("certificateMap"),
                **(
                    {"probe": f"shorcheck scan {ip}:{port}"}
                    if scheme.startswith("EXTERNAL") and ip
                    else {}
                ),
            },
        )
        policy.properties["used_by"].append(fe.name)
        for cu in px.get("sslCertificates", []):
            ca = certs.get(cu)
            if ca:
                fe.properties["certificates"].append(ca.id)
                ca.properties["used_by"].append(fe.name)
        ctx.assets.append(fe)
        n += 1

    ctx.assets.extend(policies.values())
    if default_policy:
        ctx.assets.append(default_policy)
    return n


# --------------------------------------------------------------------------- Certificate Manager


def collect_certificate_manager(ctx: Context) -> int:
    c, p = ctx.client, ctx.project
    n = 0
    try:
        # One call for every location ("-" is the API's wildcard).
        certs = c.list_all(f"{CERTMGR}/projects/{p}/locations/-/certificates", "certificates")
    except ApiError as exc:
        if exc.status not in (400, 404):
            raise
        lids = [
            loc.get("locationId") or loc.get("name", "").rsplit("/", 1)[-1]
            for loc in c.list_all(f"{CERTMGR}/projects/{p}/locations", "locations")
        ]
        with ThreadPoolExecutor(max_workers=8) as pool:
            per_loc = pool.map(
                lambda lid: c.list_all(
                    f"{CERTMGR}/projects/{p}/locations/{lid}/certificates", "certificates"
                ),
                lids,
            )
            certs = [cert for lst in per_loc for cert in lst]
    for cert in certs:
        lid = cert["name"].split("/locations/", 1)[-1].split("/", 1)[0]
        short = cert["name"].split("/locations/", 1)[-1]
        ev = ctx.evidence(
            "gcp:certificatemanager.certificates.list",
            cert["name"],
            {
                "status": "ok",
                "managed": "managed" in cert,
                "expireTime": cert.get("expireTime"),
                "sanDnsnames": cert.get("sanDnsnames", [])[:10],
                "scope": cert.get("scope", "DEFAULT"),
            },
            f"gcloud certificate-manager certificates describe {short.rsplit('/', 1)[-1]} "
            f"--location {lid} --project {p} --format=json",
        )
        asset = certificate_asset(
            ctx,
            ctx.pid("certificate", short),
            cert.get("pemCertificate", ""),
            ev,
            {
                "project": p,
                "resource": short,
                "source": "Certificate Manager",
                "managed_by": "Google (managed)" if "managed" in cert else "you",
                "used_by": [],
            },
        )
        if asset:
            ctx.assets.append(asset)
            n += 1
    return n


# --------------------------------------------------------------------------- Cloud SQL


def collect_cloud_sql(ctx: Context) -> int:
    c, p = ctx.client, ctx.project
    n = 0
    for inst in c.list_all(f"{SQLADMIN}/projects/{p}/instances", "items"):
        ipc = (inst.get("settings") or {}).get("ipConfiguration") or {}
        ssl_mode = ipc.get("sslMode") or (
            "ENCRYPTED_ONLY" if ipc.get("requireSsl") else "ALLOW_UNENCRYPTED_AND_ENCRYPTED"
        )
        ev = ctx.evidence(
            "gcp:sqladmin.instances.list",
            f"projects/{p}/instances/{inst['name']}",
            {
                "status": "ok",
                "databaseVersion": inst.get("databaseVersion"),
                "sslMode": ipc.get("sslMode"),
                "requireSsl": ipc.get("requireSsl"),
                "ipv4Enabled": ipc.get("ipv4Enabled"),
                "privateNetwork": bool(ipc.get("privateNetwork")),
                "kmsKeyName": (inst.get("diskEncryptionConfiguration") or {}).get("kmsKeyName"),
                "serverCaMode": ipc.get("serverCaMode"),
            },
            f"gcloud sql instances describe {inst['name']} --project {p} "
            "--format='json(databaseVersion,settings.ipConfiguration,serverCaCert.expirationTime)'",
        )
        db = Asset(
            id=ctx.pid("sql", inst["name"]),
            type=AssetType.DATABASE,
            name=f"Cloud SQL {inst['name']} ({inst.get('databaseVersion', '?')})",
            owner=ctx.owner,
            evidence=[ev],
            properties={
                "project": p,
                "service": "cloud-sql",
                "ssl_mode": ssl_mode,
                "public_ip": bool(ipc.get("ipv4Enabled")),
                "region": inst.get("region"),
                "encryption": _at_rest(
                    (inst.get("diskEncryptionConfiguration") or {}).get("kmsKeyName")
                ),
            },
        )
        db.crypto_uses.append(
            CryptoUse(
                algorithm="TLS",
                purpose=Purpose.PROTOCOL,
                protocol="TLS",
                parameters={"ssl_mode": ssl_mode},
                quantum_risk=QuantumRisk.HIGH,  # classical TLS key exchange to the database
                evidence=[ev],
            )
        )
        ca = (inst.get("serverCaCert") or {}).get("cert")
        if ca:
            ca_ev = ctx.evidence(
                "gcp:sqladmin.instances.list",
                f"projects/{p}/instances/{inst['name']}/serverCaCert",
                {"status": "ok", "expirationTime": inst["serverCaCert"].get("expirationTime")},
                f"gcloud sql instances describe {inst['name']} --project {p} "
                "--format='value(serverCaCert.cert)' | openssl x509 -noout -text",
            )
            ca_asset = certificate_asset(
                ctx,
                ctx.pid("sql-server-ca", inst["name"]),
                ca,
                ca_ev,
                {
                    "project": p,
                    "resource": f"{inst['name']} server CA",
                    "source": "Cloud SQL server CA",
                    "managed_by": "Google (managed)",
                    "used_by": [db.name],
                },
            )
            if ca_asset:
                db.properties["server_ca"] = ca_asset.id
                ctx.assets.append(ca_asset)
        ctx.assets.append(db)
        n += 1
    return n


# --------------------------------------------------------------------------- Cloud KMS

# KMS algorithm -> (display, purpose, key size, quantum risk)
_KMS_PQ = re.compile(r"ML_DSA|SLH_DSA|ML_KEM|KEM_XWING|PQ_", re.I)


def kms_algorithm(alg: str) -> tuple[str, Purpose, int | None, QuantumRisk]:
    a = alg.upper()
    if _KMS_PQ.search(a):
        purpose = Purpose.KEY_EXCHANGE if ("KEM" in a or "XWING" in a) else Purpose.SIGNATURE
        return alg, purpose, None, QuantumRisk.NONE
    m = re.match(r"RSA_(SIGN|DECRYPT)_\w*?_(\d{4})", a)
    if m:
        kind, bits = m.groups()
        if kind == "DECRYPT":
            return f"RSA-{bits} decryption", Purpose.KEY_EXCHANGE, int(bits), QuantumRisk.HIGH
        return f"RSA-{bits} signing", Purpose.SIGNATURE, int(bits), QuantumRisk.MEDIUM
    m = re.match(r"EC_SIGN_(P256|P384|SECP256K1)", a)
    if m:
        size = {"P256": 256, "P384": 384, "SECP256K1": 256}[m.group(1)]
        return f"ECDSA {m.group(1)} signing", Purpose.SIGNATURE, size, QuantumRisk.MEDIUM
    if a.startswith("EC_SIGN_ED25519"):
        return "Ed25519 signing", Purpose.SIGNATURE, 256, QuantumRisk.MEDIUM
    if a == "GOOGLE_SYMMETRIC_ENCRYPTION":
        return "AES-256-GCM", Purpose.SYMMETRIC, 256, QuantumRisk.LOW
    m = re.match(r"AES_(128|256)_(GCM|CBC|CTR)", a)
    if m:
        return f"AES-{m.group(1)}-{m.group(2)}", Purpose.SYMMETRIC, int(m.group(1)), QuantumRisk.LOW
    m = re.match(r"HMAC_SHA(1|224|256|384|512)", a)
    if m:
        return f"HMAC-SHA{m.group(1)}", Purpose.HASH, None, QuantumRisk.LOW
    return alg, Purpose.SYMMETRIC, None, QuantumRisk.LOW


def _duration_days(text: str | None) -> float | None:
    """KMS durations look like ``7776000s``."""
    if not text or not text.endswith("s"):
        return None
    try:
        return float(text[:-1]) / 86400
    except ValueError:
        return None


# Versions that still hold usable (or re-enableable) key material.
LIVE_STATES = ("ENABLED", "DISABLED", "PENDING_GENERATION", "PENDING_IMPORT")


def _version_states(c: GcpClient, key_name: str) -> dict[str, int] | None:
    """Count a key's versions by state; None if they cannot be listed."""
    try:
        versions = c.list_all(f"{KMS}/{key_name}/cryptoKeyVersions", "cryptoKeyVersions")
    except ApiError:
        return None
    out: dict[str, int] = {}
    for v in versions:
        out[v.get("state", "UNKNOWN")] = out.get(v.get("state", "UNKNOWN"), 0) + 1
    return out


def collect_kms(ctx: Context) -> int:
    c, p = ctx.client, ctx.project
    n = 0
    lids = [
        loc.get("locationId") or loc.get("name", "").rsplit("/", 1)[-1]
        for loc in c.list_all(f"{KMS}/projects/{p}/locations", "locations")
    ]
    # Key rings can be in any of ~50 locations: list them in parallel.
    with ThreadPoolExecutor(max_workers=8) as pool:
        ring_lists = list(
            pool.map(
                lambda lid: c.list_all(f"{KMS}/projects/{p}/locations/{lid}/keyRings", "keyRings"),
                lids,
            )
        )
    keys = [
        key
        for rings in ring_lists
        for ring in rings
        for key in c.list_all(f"{KMS}/{ring['name']}/cryptoKeys", "cryptoKeys")
    ]
    with ThreadPoolExecutor(max_workers=8) as pool:
        states = list(pool.map(lambda k: _version_states(c, k["name"]), keys))
    for key, vstates in zip(keys, states, strict=True):
        live = None if vstates is None else sum(vstates.get(s, 0) for s in LIVE_STATES)
        tmpl = key.get("versionTemplate") or {}
        alg = tmpl.get("algorithm") or (key.get("primary") or {}).get("algorithm", "?")
        label, purpose, size, risk = kms_algorithm(alg)
        short = key["name"].split("/locations/", 1)[-1]
        ev = ctx.evidence(
            "gcp:cloudkms.cryptoKeys.list",
            key["name"],
            {
                "status": "ok",
                "purpose": key.get("purpose"),
                "algorithm": alg,
                "protectionLevel": tmpl.get("protectionLevel"),
                "rotationPeriod": key.get("rotationPeriod"),
                "primaryState": (key.get("primary") or {}).get("state"),
                "versionStates": vstates,
            },
            f"gcloud kms keys versions list --key {key['name']} "
            "--format='table(name.basename(),state,algorithm)'",
        )
        asset = Asset(
            id=ctx.pid("kms", short),
            type=AssetType.KEY,
            name=f"KMS key {short}",
            owner=ctx.owner,
            evidence=[ev],
            properties={
                "project": p,
                "kind": "cloud-kms",
                "kms_purpose": key.get("purpose"),
                "kms_algorithm": alg,
                "protection_level": tmpl.get("protectionLevel"),
                "rotation_days": _duration_days(key.get("rotationPeriod")),
                "primary_state": (key.get("primary") or {}).get("state"),
                "version_states": vstates,
                # None = could not list versions; 0 = every version destroyed or
                # scheduled for destruction (no key material left to protect).
                "live_versions": live,
            },
            crypto_uses=[
                CryptoUse(
                    algorithm=label,
                    purpose=purpose,
                    protocol="Cloud KMS",
                    key_size=size,
                    parameters={"kms_algorithm": alg},
                    quantum_risk=risk,
                    evidence=[ev],
                )
            ],
        )
        ctx.assets.append(asset)
        n += 1
    return n


# --------------------------------------------------------------------------- service-account keys


def _age_days(ts: str | None, now: datetime | None = None) -> int | None:
    if not ts:
        return None
    try:
        t = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    return ((now or datetime.now(timezone.utc)) - t).days


def collect_service_account_keys(ctx: Context) -> int:
    c, p = ctx.client, ctx.project
    n = 0
    for sa in c.list_all(f"{IAM}/projects/{p}/serviceAccounts", "accounts"):
        keys = c.get(f"{IAM}/{sa['name']}/keys", {"keyTypes": "USER_MANAGED"}).get("keys", [])
        for k in keys:
            key_id = k["name"].rsplit("/", 1)[-1]
            alg = k.get("keyAlgorithm", "")
            m = re.search(r"RSA_(\d+)", alg)
            size = int(m.group(1)) if m else None
            age = _age_days(k.get("validAfterTime"))
            ev = ctx.evidence(
                "gcp:iam.serviceAccounts.keys.list",
                f"{sa['email']} key {key_id[:8]}…",
                {
                    "status": "ok",
                    "keyAlgorithm": alg,
                    "keyOrigin": k.get("keyOrigin"),
                    "keyType": k.get("keyType"),
                    "validAfterTime": k.get("validAfterTime"),
                    "validBeforeTime": k.get("validBeforeTime"),
                    "disabled": bool(k.get("disabled")),
                    "age_days": age,
                },
                f"gcloud iam service-accounts keys list --iam-account {sa['email']} "
                "--managed-by user --format=json",
            )
            ctx.assets.append(
                Asset(
                    id=ctx.pid("sa-key", f"{sa['email']}/{key_id[:12]}"),
                    type=AssetType.KEY,
                    name=f"service-account key {key_id[:8]}… of {sa['email']}",
                    owner=ctx.owner,
                    evidence=[ev],
                    properties={
                        "project": p,
                        "kind": "service-account-key",
                        "service_account": sa["email"],
                        "key_origin": k.get("keyOrigin"),
                        "age_days": age,
                        "disabled": bool(k.get("disabled")),
                        "valid_before": k.get("validBeforeTime"),
                    },
                    crypto_uses=[
                        CryptoUse(
                            algorithm="RSA",
                            purpose=Purpose.SIGNATURE,
                            protocol="Google service-account key (JWT signing)",
                            key_size=size,
                            parameters={"key_algorithm": alg},
                            quantum_risk=QuantumRisk.MEDIUM,
                            evidence=[ev],
                        )
                    ],
                )
            )
            n += 1
    return n


# --------------------------------------------------------------------------- data at rest


def _at_rest(kms_key: str | None) -> str:
    """Google encrypts all stored data with AES-256; the key is Google's or yours (CMEK)."""
    if kms_key:
        return f"AES-256, customer-managed key {_kms_short(kms_key)}"
    return "AES-256, Google-managed key"


def _kms_short(name: str) -> str:
    """``projects/p/locations/l/keyRings/r/cryptoKeys/k[/cryptoKeyVersions/n]`` -> ``r/k``."""
    m = re.search(r"keyRings/([^/]+)/cryptoKeys/([^/]+)", name or "")
    return f"{m.group(1)}/{m.group(2)}" if m else (name or "")


_PRODUCT = {
    "cloud-storage": "Cloud Storage",
    "firestore": "Firestore",
    "datastore": "Datastore",
    "spanner": "Spanner",
    "bigtable": "Bigtable",
}


def _capped(ctx: Context, items: list[dict[str, Any]], what: str) -> list[dict[str, Any]]:
    if len(items) > CAP:
        ctx.notes.append(f"{what}: {len(items)} found, first {CAP} read.")
    return items[:CAP]


def _store(
    ctx: Context,
    *,
    kind: str,
    name: str,
    label: str,
    service: str,
    location: str | None,
    kms_key: str | None,
    ev: Evidence,
    **extra: Any,
) -> Asset:
    enc = _at_rest(kms_key)
    return Asset(
        id=ctx.pid(kind, name),
        type=AssetType.STORAGE,
        name=label,
        owner=ctx.owner,
        evidence=[ev],
        properties={
            "project": ctx.project,
            "service": service,
            "location": location,
            "encryption": enc,
            "cmek": bool(kms_key),
            **extra,
        },
        crypto_uses=[
            CryptoUse(
                algorithm="AES-256",
                purpose=Purpose.SYMMETRIC,
                protocol=f"{_PRODUCT[service]} at rest: {enc.split(', ', 1)[1]}",
                key_size=256,
                quantum_risk=QuantumRisk.LOW,
                evidence=[ev],
            )
        ],
    )


def collect_cloud_storage(ctx: Context) -> int:
    c, p = ctx.client, ctx.project
    buckets = _capped(
        ctx, c.list_all(f"{STORAGE}/b", "items", {"project": p}), "Cloud Storage buckets"
    )
    for b in buckets:
        kms = (b.get("encryption") or {}).get("defaultKmsKeyName")
        iam = b.get("iamConfiguration") or {}
        ev = ctx.evidence(
            "gcp:storage.buckets.list",
            f"gs://{b['name']}",
            {
                "status": "ok",
                "location": b.get("location"),
                "defaultKmsKeyName": kms,
                "publicAccessPrevention": iam.get("publicAccessPrevention"),
            },
            f"gcloud storage buckets describe gs://{b['name']} "
            "--format='json(location,default_kms_key,public_access_prevention)'",
        )
        ctx.assets.append(
            _store(
                ctx,
                kind="gcs",
                name=b["name"],
                label=f"Cloud Storage bucket {b['name']} ({b.get('location', '?').lower()})",
                service="cloud-storage",
                location=(b.get("location") or "").lower() or None,
                kms_key=kms,
                ev=ev,
                bucket=b["name"],
            )
        )
    return len(buckets)


def collect_firestore(ctx: Context) -> int:
    c, p = ctx.client, ctx.project
    dbs = _capped(
        ctx, c.list_all(f"{FIRESTORE}/projects/{p}/databases", "databases"), "Firestore databases"
    )
    for db in dbs:
        short = db["name"].rsplit("/", 1)[-1]
        kms = (db.get("cmekConfig") or {}).get("kmsKeyName")
        mode = "Datastore mode" if db.get("type") == "DATASTORE_MODE" else "Firestore"
        ev = ctx.evidence(
            "gcp:firestore.databases.list",
            db["name"],
            {
                "status": "ok",
                "type": db.get("type"),
                "locationId": db.get("locationId"),
                "kmsKeyName": kms,
            },
            f"gcloud firestore databases describe --database={short} --project {p}",
        )
        ctx.assets.append(
            _store(
                ctx,
                kind="firestore",
                name=short,
                label=f"{mode} database {short} ({db.get('locationId', '?')})",
                service="datastore" if db.get("type") == "DATASTORE_MODE" else "firestore",
                location=db.get("locationId"),
                kms_key=kms,
                ev=ev,
            )
        )
    return len(dbs)


def collect_spanner(ctx: Context) -> int:
    c, p = ctx.client, ctx.project
    n = 0
    instances = _capped(
        ctx, c.list_all(f"{SPANNER}/projects/{p}/instances", "instances"), "Spanner instances"
    )
    for inst in instances:
        iname = inst["name"].rsplit("/", 1)[-1]
        config = (inst.get("config") or "").rsplit("/", 1)[-1]
        for db in c.list_all(f"{SPANNER}/{inst['name']}/databases", "databases")[:CAP]:
            dname = db["name"].rsplit("/", 1)[-1]
            kms = (db.get("encryptionConfig") or {}).get("kmsKeyName") or next(
                iter((db.get("encryptionConfig") or {}).get("kmsKeyNames") or []), None
            )
            ev = ctx.evidence(
                "gcp:spanner.databases.list",
                db["name"],
                {"status": "ok", "config": config, "kmsKeyName": kms},
                f"gcloud spanner databases describe {dname} --instance {iname} --project {p}",
            )
            ctx.assets.append(
                _store(
                    ctx,
                    kind="spanner",
                    name=f"{iname}/{dname}",
                    label=f"Spanner database {iname}/{dname} ({config})",
                    service="spanner",
                    location=config,
                    kms_key=kms,
                    ev=ev,
                )
            )
            n += 1
    return n


def collect_bigtable(ctx: Context) -> int:
    c, p = ctx.client, ctx.project
    n = 0
    instances = _capped(
        ctx, c.list_all(f"{BIGTABLE}/projects/{p}/instances", "instances"), "Bigtable instances"
    )
    for inst in instances:
        iname = inst["name"].rsplit("/", 1)[-1]
        for cl in c.list_all(f"{BIGTABLE}/{inst['name']}/clusters", "clusters")[:CAP]:
            cname = cl["name"].rsplit("/", 1)[-1]
            loc = (cl.get("location") or "").rsplit("/", 1)[-1]
            kms = (cl.get("encryptionConfig") or {}).get("kmsKeyName")
            ev = ctx.evidence(
                "gcp:bigtableadmin.clusters.list",
                cl["name"],
                {"status": "ok", "location": loc, "kmsKeyName": kms},
                f"gcloud bigtable clusters describe {cname} --instance {iname} --project {p}",
            )
            ctx.assets.append(
                _store(
                    ctx,
                    kind="bigtable",
                    name=f"{iname}/{cname}",
                    label=f"Bigtable cluster {iname}/{cname} ({loc})",
                    service="bigtable",
                    location=loc,
                    kms_key=kms,
                    ev=ev,
                )
            )
            n += 1
    return n


# --------------------------------------------------------------------------- Memorystore, AlloyDB


def _location(name: str) -> str:
    m = re.search(r"/locations/([^/]+)/", name or "")
    return m.group(1) if m else ""


def _tls_db(
    ctx: Context,
    *,
    kind: str,
    name: str,
    label: str,
    service: str,
    ssl_mode: str,
    encrypted: bool,
    ev: Evidence,
    public_ip: bool,
    kms_key: str | None,
    **extra: Any,
) -> Asset:
    db = Asset(
        id=ctx.pid(kind, name),
        type=AssetType.DATABASE,
        name=label,
        owner=ctx.owner,
        evidence=[ev],
        properties={
            "project": ctx.project,
            "service": service,
            "ssl_mode": ssl_mode,
            "encrypted_in_transit": encrypted,
            "public_ip": public_ip,
            "encryption": _at_rest(kms_key),
            **extra,
        },
    )
    if encrypted:
        db.crypto_uses.append(
            CryptoUse(
                algorithm="TLS",
                purpose=Purpose.PROTOCOL,
                protocol="TLS",
                parameters={"ssl_mode": ssl_mode},
                quantum_risk=QuantumRisk.HIGH,  # classical TLS key exchange to the database
                evidence=[ev],
            )
        )
    return db


_REDIS_ON = ("SERVER_AUTHENTICATION", "TRANSIT_ENCRYPTION_MODE_SERVER_AUTHENTICATION")


def collect_memorystore(ctx: Context) -> int:
    c, p = ctx.client, ctx.project
    n = 0
    instances = c.list_all(f"{REDIS}/projects/{p}/locations/-/instances", "instances")
    for inst in _capped(ctx, instances, "Memorystore for Redis instances"):
        short = inst["name"].rsplit("/", 1)[-1]
        region = _location(inst["name"]) or inst.get("locationId", "")
        mode = inst.get("transitEncryptionMode") or "DISABLED"
        ev = ctx.evidence(
            "gcp:redis.instances.list",
            inst["name"],
            {
                "status": "ok",
                "redisVersion": inst.get("redisVersion"),
                "transitEncryptionMode": mode,
                "authEnabled": bool(inst.get("authEnabled")),
                "customerManagedKey": inst.get("customerManagedKey"),
            },
            f"gcloud redis instances describe {short} --region {region} --project {p} "
            "--format='value(transitEncryptionMode)'",
        )
        ctx.assets.append(
            _tls_db(
                ctx,
                kind="redis",
                name=f"{region}/{short}",
                label=f"Memorystore Redis {short} ({region})",
                service="memorystore-redis",
                ssl_mode=f"transit encryption {mode}",
                encrypted=mode in _REDIS_ON,
                ev=ev,
                public_ip=False,  # private service access only
                kms_key=inst.get("customerManagedKey"),
                region=region,
                auth_enabled=bool(inst.get("authEnabled")),
            )
        )
        n += 1
    clusters = c.list_all(f"{REDIS}/projects/{p}/locations/-/clusters", "clusters")
    for cl in _capped(ctx, clusters, "Memorystore for Redis clusters"):
        short = cl["name"].rsplit("/", 1)[-1]
        region = _location(cl["name"])
        mode = cl.get("transitEncryptionMode") or "TRANSIT_ENCRYPTION_MODE_DISABLED"
        ev = ctx.evidence(
            "gcp:redis.clusters.list",
            cl["name"],
            {
                "status": "ok",
                "transitEncryptionMode": mode,
                "authorizationMode": cl.get("authorizationMode"),
            },
            f"gcloud redis clusters describe {short} --region {region} --project {p} "
            "--format='value(transitEncryptionMode)'",
        )
        ctx.assets.append(
            _tls_db(
                ctx,
                kind="redis-cluster",
                name=f"{region}/{short}",
                label=f"Memorystore Redis cluster {short} ({region})",
                service="memorystore-redis",
                ssl_mode="transit encryption " + mode.removeprefix("TRANSIT_ENCRYPTION_MODE_"),
                encrypted=mode in _REDIS_ON,
                ev=ev,
                public_ip=False,
                kms_key=cl.get("kmsKey"),
                region=region,
            )
        )
        n += 1
    return n


def collect_alloydb(ctx: Context) -> int:
    c, p = ctx.client, ctx.project
    n = 0
    clusters = {
        cl["name"]: cl
        for cl in c.list_all(f"{ALLOYDB}/projects/{p}/locations/-/clusters", "clusters")
    }
    instances = c.list_all(f"{ALLOYDB}/projects/{p}/locations/-/clusters/-/instances", "instances")
    for inst in _capped(ctx, instances, "AlloyDB instances"):
        cluster_name = inst["name"].split("/instances/", 1)[0]
        cluster = clusters.get(cluster_name, {})
        cshort, ishort = cluster_name.rsplit("/", 1)[-1], inst["name"].rsplit("/", 1)[-1]
        region = _location(inst["name"])
        ssl = inst.get("sslConfig") or {}
        mode = ssl.get("sslMode") or "ENCRYPTED_ONLY"  # AlloyDB's default
        if mode in ("ALLOW_UNENCRYPTED_AND_ENCRYPTED", "SSL_MODE_ALLOW"):
            mode = "ALLOW_UNENCRYPTED_AND_ENCRYPTED"
        public = bool((inst.get("networkConfig") or {}).get("enablePublicIp"))
        kms = (cluster.get("encryptionConfig") or {}).get("kmsKeyName")
        ev = ctx.evidence(
            "gcp:alloydb.instances.list",
            inst["name"],
            {
                "status": "ok",
                "instanceType": inst.get("instanceType"),
                "sslMode": ssl.get("sslMode"),
                "caSource": ssl.get("caSource"),
                "enablePublicIp": public,
                "databaseVersion": cluster.get("databaseVersion"),
                "kmsKeyName": kms,
            },
            f"gcloud alloydb instances describe {ishort} --cluster {cshort} --region {region} "
            f"--project {p} --format='json(sslConfig,networkConfig)'",
        )
        ctx.assets.append(
            _tls_db(
                ctx,
                kind="alloydb",
                name=f"{cshort}/{ishort}",
                label=f"AlloyDB {cshort}/{ishort} ({cluster.get('databaseVersion', 'PostgreSQL')})",
                service="alloydb",
                ssl_mode=mode,
                encrypted=True,  # TLS is always available; the mode decides if it is required
                ev=ev,
                public_ip=public,
                kms_key=kms,
                region=region,
            )
        )
        n += 1
    return n


COLLECTORS: dict[str, tuple[Callable[[Context], int], str]] = {
    "load-balancers": (collect_load_balancers, "compute.googleapis.com"),
    "certificate-manager": (collect_certificate_manager, "certificatemanager.googleapis.com"),
    "cloud-sql": (collect_cloud_sql, "sqladmin.googleapis.com"),
    "cloud-kms": (collect_kms, "cloudkms.googleapis.com"),
    "service-account-keys": (collect_service_account_keys, "iam.googleapis.com"),
    "cloud-storage": (collect_cloud_storage, "storage.googleapis.com"),
    "firestore": (collect_firestore, "firestore.googleapis.com"),
    "spanner": (collect_spanner, "spanner.googleapis.com"),
    "bigtable": (collect_bigtable, "bigtableadmin.googleapis.com"),
    "memorystore": (collect_memorystore, "redis.googleapis.com"),
    "alloydb": (collect_alloydb, "alloydb.googleapis.com"),
}


def run_collectors(ctx: Context, only: list[str] | None = None) -> None:
    for name, (fn, api) in COLLECTORS.items():
        if only and name not in only:
            continue
        before = ctx.client.calls
        try:
            count = fn(ctx)
            ctx.status[name] = {"status": "ok", "resources": count}
        except ApiError as exc:
            st = {"status": exc.kind, "http": exc.status, "message": exc.message, "api": api}
            if exc.kind == "api-disabled":
                st["note"] = f"{api} is not enabled in this project, so there is nothing to read"
            ctx.status[name] = st
        ctx.status[name]["api_calls"] = ctx.client.calls - before

"""Google Cloud collectors, rules, report and CBOM, driven by synthetic API responses.

No network: a fake client answers the documented REST endpoints with made-up
resources (project "demo-project", generated certificates).
"""

from __future__ import annotations

import datetime as dt
import json
import pathlib

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from shorcheck import cli
from shorcheck.cbom import build_cbom
from shorcheck.gcp import PERMISSIONS, scan_gcp
from shorcheck.gcp.client import ApiError, GcpClient, _classify
from shorcheck.gcp.collectors import kms_algorithm
from shorcheck.model import AssetType, Purpose, QuantumRisk
from shorcheck.report import render_markdown

from .test_cbom import _check_integrity

P = "demo-project"
C = f"https://compute.googleapis.com/compute/v1/projects/{P}"
NOW = dt.datetime.now(dt.timezone.utc)


def _pem(key, cn: str, days: int) -> str:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(NOW - dt.timedelta(days=1))
        .not_valid_after(NOW + dt.timedelta(days=days))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


RSA_PEM = _pem(rsa.generate_private_key(public_exponent=65537, key_size=2048), "www.demo.test", 10)
EC_PEM = _pem(ec.generate_private_key(ec.SECP256R1()), "api.demo.test", 80)
CA_PEM = _pem(rsa.generate_private_key(public_exponent=65537, key_size=2048), "Demo SQL CA", 3000)

RESPONSES: dict[str, dict] = {
    f"{C}/aggregated/sslPolicies": {
        "items": {
            "global": {
                "sslPolicies": [
                    {
                        "name": "modern-12",
                        "selfLink": f"{C}/global/sslPolicies/modern-12",
                        "profile": "MODERN",
                        "minTlsVersion": "TLS_1_2",
                        "enabledFeatures": ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"],
                    },
                    {
                        "name": "legacy",
                        "selfLink": f"{C}/global/sslPolicies/legacy",
                        "profile": "CUSTOM",
                        "minTlsVersion": "TLS_1_0",
                        "enabledFeatures": [
                            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                            "TLS_RSA_WITH_AES_128_GCM_SHA256",
                            "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
                        ],
                    },
                ]
            },
            "regions/us-east1": {"warning": {"code": "NO_RESULTS_ON_PAGE"}},
        }
    },
    f"{C}/aggregated/sslCertificates": {
        "items": {
            "global": {
                "sslCertificates": [
                    {
                        "name": "www-cert",
                        "selfLink": f"{C}/global/sslCertificates/www-cert",
                        "type": "SELF_MANAGED",
                        "certificate": RSA_PEM,
                    },
                    {
                        "name": "pending-managed",
                        "selfLink": f"{C}/global/sslCertificates/pending-managed",
                        "type": "MANAGED",
                        "managed": {"domains": ["new.demo.test"], "status": "PROVISIONING"},
                    },
                ]
            }
        }
    },
    f"{C}/aggregated/targetHttpsProxies": {
        "items": {
            "global": {
                "targetHttpsProxies": [
                    {
                        "name": "proxy-a",
                        "selfLink": f"{C}/global/targetHttpsProxies/proxy-a",
                        "sslPolicy": f"{C}/global/sslPolicies/modern-12",
                        "sslCertificates": [f"{C}/global/sslCertificates/www-cert"],
                    },
                    {"name": "proxy-b", "selfLink": f"{C}/global/targetHttpsProxies/proxy-b"},
                ]
            }
        }
    },
    f"{C}/global/targetSslProxies": {},
    f"{C}/aggregated/forwardingRules": {
        "items": {
            "global": {
                "forwardingRules": [
                    {
                        "name": "fr-a",
                        "selfLink": f"{C}/global/forwardingRules/fr-a",
                        "IPAddress": "203.0.113.10",
                        "portRange": "443-443",
                        "loadBalancingScheme": "EXTERNAL_MANAGED",
                        "target": f"{C}/global/targetHttpsProxies/proxy-a",
                    },
                    {
                        "name": "fr-b",
                        "selfLink": f"{C}/global/forwardingRules/fr-b",
                        "IPAddress": "203.0.113.11",
                        "portRange": "443-443",
                        "loadBalancingScheme": "EXTERNAL",
                        "target": f"{C}/global/targetHttpsProxies/proxy-b",
                    },
                    {
                        "name": "fr-pool",
                        "selfLink": f"{C}/regions/us-east1/forwardingRules/fr-pool",
                        "IPAddress": "203.0.113.12",
                        "target": f"{C}/regions/us-east1/targetPools/pool",
                    },
                ]
            }
        }
    },
    f"https://certificatemanager.googleapis.com/v1/projects/{P}/locations": {
        "locations": [{"locationId": "global"}]
    },
    f"https://certificatemanager.googleapis.com/v1/projects/{P}/locations/-/certificates": {
        "certificates": [
            {
                "name": f"projects/{P}/locations/global/certificates/api-cert",
                "pemCertificate": EC_PEM,
                "managed": {"domains": ["api.demo.test"]},
            }
        ]
    },
    f"https://sqladmin.googleapis.com/v1/projects/{P}/instances": {
        "items": [
            {
                "name": "pg1",
                "databaseVersion": "POSTGRES_16",
                "region": "europe-west1",
                "settings": {
                    "ipConfiguration": {
                        "ipv4Enabled": True,
                        "sslMode": "ALLOW_UNENCRYPTED_AND_ENCRYPTED",
                    }
                },
                "serverCaCert": {"cert": CA_PEM, "expirationTime": "2034-01-01T00:00:00Z"},
            },
            {
                "name": "pg2",
                "databaseVersion": "POSTGRES_16",
                "settings": {"ipConfiguration": {"sslMode": "ENCRYPTED_ONLY"}},
            },
        ]
    },
    f"https://cloudkms.googleapis.com/v1/projects/{P}/locations": {
        "locations": [{"locationId": "global"}, {"locationId": "europe-west1"}]
    },
    f"https://cloudkms.googleapis.com/v1/projects/{P}/locations/global/keyRings": {
        "keyRings": [{"name": f"projects/{P}/locations/global/keyRings/ring"}]
    },
    f"https://cloudkms.googleapis.com/v1/projects/{P}/locations/europe-west1/keyRings": {},
    f"https://cloudkms.googleapis.com/v1/projects/{P}/locations/global/keyRings/ring/cryptoKeys": {
        "cryptoKeys": [
            {
                "name": f"projects/{P}/locations/global/keyRings/ring/cryptoKeys/data",
                "purpose": "ENCRYPT_DECRYPT",
                "versionTemplate": {
                    "algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION",
                    "protectionLevel": "SOFTWARE",
                },
                "primary": {"state": "ENABLED"},
            },
            {
                "name": f"projects/{P}/locations/global/keyRings/ring/cryptoKeys/wrap",
                "purpose": "ASYMMETRIC_DECRYPT",
                "versionTemplate": {"algorithm": "RSA_DECRYPT_OAEP_3072_SHA256"},
            },
            {
                "name": f"projects/{P}/locations/global/keyRings/ring/cryptoKeys/sign",
                "purpose": "ASYMMETRIC_SIGN",
                "versionTemplate": {"algorithm": "EC_SIGN_P256_SHA256"},
            },
            {
                "name": f"projects/{P}/locations/global/keyRings/ring/cryptoKeys/pq",
                "purpose": "ASYMMETRIC_SIGN",
                "versionTemplate": {"algorithm": "PQ_SIGN_ML_DSA_65"},
            },
        ]
    },
    f"https://cloudkms.googleapis.com/v1/projects/{P}/locations/global/keyRings/ring/cryptoKeys/data/cryptoKeyVersions": {
        "cryptoKeyVersions": [{"state": "ENABLED"}, {"state": "DESTROYED"}]
    },
    f"https://cloudkms.googleapis.com/v1/projects/{P}/locations/global/keyRings/ring/cryptoKeys/wrap/cryptoKeyVersions": {
        "cryptoKeyVersions": [{"state": "ENABLED"}, {"state": "DESTROYED"}]
    },
    f"https://cloudkms.googleapis.com/v1/projects/{P}/locations/global/keyRings/ring/cryptoKeys/sign/cryptoKeyVersions": {
        "cryptoKeyVersions": [{"state": "ENABLED"}, {"state": "DESTROYED"}]
    },
    f"https://cloudkms.googleapis.com/v1/projects/{P}/locations/global/keyRings/ring/cryptoKeys/pq/cryptoKeyVersions": {
        "cryptoKeyVersions": [{"state": "ENABLED"}, {"state": "DESTROYED"}]
    },
    f"https://iam.googleapis.com/v1/projects/{P}/serviceAccounts": {
        "accounts": [
            {
                "name": f"projects/{P}/serviceAccounts/ci@{P}.iam.gserviceaccount.com",
                "email": f"ci@{P}.iam.gserviceaccount.com",
            }
        ]
    },
    f"https://iam.googleapis.com/v1/projects/{P}/serviceAccounts/ci@{P}.iam.gserviceaccount.com/keys": {
        "keys": [
            {
                "name": f"projects/{P}/serviceAccounts/ci@{P}.iam.gserviceaccount.com/keys/"
                "0123456789abcdef0123456789abcdef01234567",
                "keyAlgorithm": "KEY_ALG_RSA_2048",
                "keyOrigin": "GOOGLE_PROVIDED",
                "keyType": "USER_MANAGED",
                "validAfterTime": (NOW - dt.timedelta(days=400)).isoformat(),
            }
        ]
    },
}


KEY = f"projects/{P}/locations/europe-west1/keyRings/data/cryptoKeys/cmek"
RESPONSES.update(
    {
        "https://storage.googleapis.com/storage/v1/b": {
            "items": [
                {"name": "demo-uploads", "location": "EU"},
                {
                    "name": "demo-secure",
                    "location": "EUROPE-WEST1",
                    "encryption": {"defaultKmsKeyName": KEY},
                },
            ]
        },
        f"https://firestore.googleapis.com/v1/projects/{P}/databases": {
            "databases": [
                {
                    "name": f"projects/{P}/databases/(default)",
                    "locationId": "eur3",
                    "type": "FIRESTORE_NATIVE",
                }
            ]
        },
        f"https://spanner.googleapis.com/v1/projects/{P}/instances": {
            "instances": [
                {
                    "name": f"projects/{P}/instances/orders",
                    "config": f"projects/{P}/instanceConfigs/regional-europe-west1",
                }
            ]
        },
        f"https://spanner.googleapis.com/v1/projects/{P}/instances/orders/databases": {
            "databases": [
                {
                    "name": f"projects/{P}/instances/orders/databases/main",
                    "encryptionConfig": {"kmsKeyName": KEY},
                }
            ]
        },
        f"https://bigtableadmin.googleapis.com/v2/projects/{P}/instances": {"instances": []},
        f"https://redis.googleapis.com/v1/projects/{P}/locations/-/instances": {
            "instances": [
                {
                    "name": f"projects/{P}/locations/europe-west1/instances/cache",
                    "redisVersion": "REDIS_7_2",
                    "transitEncryptionMode": "DISABLED",
                },
                {
                    "name": f"projects/{P}/locations/europe-west1/instances/sessions",
                    "redisVersion": "REDIS_7_2",
                    "transitEncryptionMode": "SERVER_AUTHENTICATION",
                    "authEnabled": True,
                },
            ]
        },
        f"https://redis.googleapis.com/v1/projects/{P}/locations/-/clusters": {
            "clusters": [
                {
                    "name": f"projects/{P}/locations/europe-west1/clusters/big",
                    "transitEncryptionMode": "TRANSIT_ENCRYPTION_MODE_SERVER_AUTHENTICATION",
                }
            ]
        },
        f"https://alloydb.googleapis.com/v1/projects/{P}/locations/-/clusters": {
            "clusters": [
                {
                    "name": f"projects/{P}/locations/europe-west1/clusters/analytics",
                    "databaseVersion": "POSTGRES_16",
                    "encryptionConfig": {"kmsKeyName": KEY},
                }
            ]
        },
        f"https://alloydb.googleapis.com/v1/projects/{P}/locations/-/clusters/-/instances": {
            "instances": [
                {
                    "name": f"projects/{P}/locations/europe-west1/clusters/analytics/"
                    "instances/primary",
                    "instanceType": "PRIMARY",
                    "sslConfig": {"sslMode": "ALLOW_UNENCRYPTED_AND_ENCRYPTED"},
                    "networkConfig": {"enablePublicIp": True},
                },
                {
                    "name": f"projects/{P}/locations/europe-west1/clusters/analytics/"
                    "instances/reader",
                    "instanceType": "READ_POOL",
                    "sslConfig": {"sslMode": "ENCRYPTED_ONLY"},
                },
            ]
        },
    }
)


class FakeClient(GcpClient):
    def __init__(self, responses=None, fail: dict[str, ApiError] | None = None):
        super().__init__(token="fake")
        self.responses = RESPONSES if responses is None else responses
        self.fail = fail or {}
        self.urls: list[str] = []

    def get(self, url, params=None):
        self.calls += 1
        self.urls.append(url)
        for prefix, err in self.fail.items():
            if url.startswith(prefix):
                raise err
        if url not in self.responses:
            raise AssertionError(f"unexpected URL {url}")
        return self.responses[url]


@pytest.fixture(scope="module")
def result():
    return scan_gcp([P], client=FakeClient(), probe_endpoints=False)


def _rules(result):
    return {f.rule_id for f in result.findings}


def test_all_collectors_ran(result):
    proj = next(a for a in result.assets if a.type == AssetType.CLOUD_PROJECT)
    statuses = {k: v["status"] for k, v in proj.properties["collectors"].items()}
    assert set(statuses.values()) == {"ok"}
    assert result.environment["scan_type"] == "gcp"


def test_load_balancer_frontends_and_policies(result):
    fes = {a.name.split()[0]: a for a in result.assets if a.type == AssetType.LB_FRONTEND}
    assert set(fes) == {"fr-a", "fr-b"}  # the target-pool rule is not TLS
    assert fes["fr-a"].properties["probe"] == "shorcheck scan 203.0.113.10:443"
    pols = {a.id: a for a in result.assets if a.type == AssetType.TLS_POLICY}
    default = pols[f"gcp:{P}:sslPolicy:(google-default)"]
    assert default.properties["implicit_default"]
    assert fes["fr-b"].properties["ssl_policy"] == default.id
    legacy = next(p for p in pols.values() if p.name == "legacy")
    assert legacy.properties["used_by"] == []
    by_rule = {}
    for f in result.findings:
        by_rule.setdefault(f.rule_id, []).append(f)
    # the implicit default is in use: high; the unattached legacy policy: low
    sev = {f.asset_id: f.severity.value for f in by_rule["HYG-GCP-TLS-001"]}
    assert sev[default.id] == "high" and sev[legacy.id] == "low"
    assert {f.asset_id for f in by_rule["PQC-GCP-TLS-002"]} == {default.id, legacy.id}
    assert "HYG-GCP-CIPHER-001" in by_rule
    modern = next(p for p in pols.values() if p.name == "modern-12")
    assert not [f for f in result.findings if f.asset_id == modern.id]


def test_certificates_reuse_shared_rules(result):
    certs = {a.name: a for a in result.assets if a.type == AssetType.CERTIFICATE}
    assert {"CN=www.demo.test", "CN=api.demo.test", "CN=Demo SQL CA"} <= set(certs)
    assert certs["CN=www.demo.test"].properties["used_by"]
    rules_on = {(f.asset_id, f.rule_id) for f in result.findings}
    www = certs["CN=www.demo.test"].id
    assert (www, "PQC-CERT-001") in rules_on
    assert (www, "HYG-CERT-001") in rules_on  # expires in 10 days
    assert (certs["CN=api.demo.test"].id, "HYG-CERT-001") not in rules_on
    # the managed certificate still provisioning has no PEM, so no asset
    assert not any("new.demo.test" in a.name for a in result.assets)


def test_cloud_sql(result):
    f = [f for f in result.findings if f.rule_id == "HYG-GCP-SQL-001"]
    assert len(f) == 1 and f[0].severity.value == "high" and "pg1" in f[0].title


def test_kms_and_sa_keys(result):
    titles = {f.rule_id: f for f in result.findings}
    assert "RSA" in titles["PQC-GCP-KMS-001"].title
    assert titles["PQC-GCP-KMS-002"].quantum_risk == QuantumRisk.MEDIUM
    assert titles["PQC-GCP-KMS-PQ-001"].severity.value == "info"
    assert "no automatic rotation" in titles["HYG-GCP-KMS-001"].title
    sa = titles["HYG-GCP-SAKEY-001"]
    assert sa.severity.value == "high" and "400 days" in sa.title
    # the key id is shortened everywhere it is shown
    assert "0123456789abcdef0123456789abcdef01234567" not in json.dumps(result.to_dict())


def test_no_certificate_bodies_or_tokens_in_output(result):
    text = result.to_json() + render_markdown(result) + json.dumps(build_cbom(result))
    assert "BEGIN CERTIFICATE" not in text
    assert "fake" not in text.split('"credentials"')[0]  # token never reported
    assert RSA_PEM.splitlines()[1] not in text


def test_report_sections(result):
    md = render_markdown(result)
    for heading in (
        "## Coverage",
        "## Load balancer frontends",
        "## Findings",
        "## Certificates",
        "## Keys",
        "## Databases",
        "## Limitations",
    ):
        assert heading in md
    assert "`shorcheck scan 203.0.113.10:443`" in md


def test_cbom_from_gcp(result):
    bom = build_cbom(result)
    _check_integrity(bom)
    names = {c["name"] for c in bom["components"]}
    assert {"ML-DSA-65", "RSA-3072", "AES-256-GCM", "ECDSA-P-256"} <= names
    keys = [
        c
        for c in bom["components"]
        if c["cryptoProperties"]["assetType"] == "related-crypto-material"
    ]
    kinds = {c["cryptoProperties"]["relatedCryptoMaterialProperties"]["type"] for c in keys}
    assert {"secret-key", "private-key", "public-key"} <= kinds
    assert all(
        "value" not in c["cryptoProperties"]["relatedCryptoMaterialProperties"] for c in keys
    )
    assert {s["name"].split()[0] for s in bom["services"]} >= {"fr-a", "fr-b"}


def test_disabled_api_is_reported_not_fatal():
    err = ApiError(403, "api-disabled", "Certificate Manager API has not been used")
    res = scan_gcp(
        [P],
        client=FakeClient(fail={"https://certificatemanager.googleapis.com": err}),
    )
    proj = next(a for a in res.assets if a.type == AssetType.CLOUD_PROJECT)
    st = proj.properties["collectors"]
    assert st["certificate-manager"]["status"] == "api-disabled"
    assert st["cloud-kms"]["status"] == "ok"
    assert "## Coverage" in render_markdown(res)


def test_policy_features_fetched_when_list_omits_them():
    url = f"{C}/global/sslPolicies/modern-only"
    responses = dict(RESPONSES)
    responses[f"{C}/aggregated/sslPolicies"] = {
        "items": {
            "global": {
                "sslPolicies": [
                    {
                        "name": "modern-only",
                        "selfLink": url,
                        "profile": "MODERN",
                        "minTlsVersion": "TLS_1_2",
                    },
                ]
            }
        }
    }
    responses[url] = {
        "name": "modern-only",
        "selfLink": url,
        "profile": "MODERN",
        "minTlsVersion": "TLS_1_2",
        "enabledFeatures": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
    }
    res = scan_gcp([P], client=FakeClient(responses), only=["load-balancers"])
    pol = next(a for a in res.assets if a.name == "modern-only")
    assert pol.properties["enabled_features"] == ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]
    assert not [f for f in res.findings if f.asset_id == pol.id]


def test_certificate_manager_falls_back_to_locations():
    cm = f"https://certificatemanager.googleapis.com/v1/projects/{P}/locations"
    responses = dict(RESPONSES)
    responses[f"{cm}/global/certificates"] = responses[f"{cm}/-/certificates"]
    client = FakeClient(responses, fail={f"{cm}/-/": ApiError(400, "error", "bad location")})
    res = scan_gcp([P], client=client, only=["certificate-manager"])
    assert any(a.name == "CN=api.demo.test" for a in res.assets)


def test_destroyed_kms_keys_have_no_findings():
    ring = f"https://cloudkms.googleapis.com/v1/projects/{P}/locations/global/keyRings/ring"
    responses = dict(RESPONSES)
    for k in ("data", "wrap", "sign", "pq"):
        responses[f"{ring}/cryptoKeys/{k}/cryptoKeyVersions"] = {
            "cryptoKeyVersions": [{"state": "DESTROY_SCHEDULED"}, {"state": "DESTROYED"}]
        }
    res = scan_gcp([P], client=FakeClient(responses), only=["cloud-kms"])
    keys = [a for a in res.assets if a.type == AssetType.KEY]
    assert len(keys) == 4 and all(k.properties["live_versions"] == 0 for k in keys)
    assert res.findings == []
    assert "no findings" in render_markdown(res)
    states = {
        c["cryptoProperties"]["relatedCryptoMaterialProperties"].get("state")
        for c in build_cbom(res)["components"]
        if c["cryptoProperties"]["assetType"] == "related-crypto-material"
    }
    assert states == {"destroyed"}


def test_kms_versions_not_listable_keeps_findings():
    ring = f"https://cloudkms.googleapis.com/v1/projects/{P}/locations/global/keyRings/ring"
    err = ApiError(403, "permission-denied", "no cloudkms.cryptoKeyVersions.list")
    client = FakeClient(fail={f"{ring}/cryptoKeys/wrap/cryptoKeyVersions": err})
    res = scan_gcp([P], client=client, only=["cloud-kms"])
    wrap = next(a for a in res.assets if a.name.endswith("/wrap"))
    assert wrap.properties["live_versions"] is None
    assert any(f.rule_id == "PQC-GCP-KMS-001" for f in res.findings)


def test_only_runs_selected_collectors():
    client = FakeClient()
    scan_gcp([P], client=client, only=["cloud-kms"])
    assert all("cloudkms" in u for u in client.urls)


def test_paging():
    url = "https://cloudkms.googleapis.com/v1/x"

    class Pager(GcpClient):
        def __init__(self):
            super().__init__(token="t")
            self.seen = []

        def get(self, u, params=None):
            self.seen.append(dict(params or {}))
            if not params or "pageToken" not in params:
                return {"keyRings": [{"name": "a"}], "nextPageToken": "n1"}
            return {"keyRings": [{"name": "b"}]}

    pager = Pager()
    assert [r["name"] for r in pager.list_all(url, "keyRings")] == ["a", "b"]
    assert pager.seen[1]["pageToken"] == "n1"


def test_client_is_read_only_and_google_only():
    client = GcpClient(token="t")
    with pytest.raises(ValueError):
        client.get("https://example.com/api")
    assert not hasattr(client, "post")


@pytest.mark.parametrize(
    ("status", "body", "kind"),
    [
        (403, {"error": {"details": [{"reason": "SERVICE_DISABLED"}]}}, "api-disabled"),
        (403, {"error": {"message": "caller does not have permission"}}, "permission-denied"),
        (403, {"error": {"message": "requires a quota project"}}, "needs-quota-project"),
        (404, {}, "not-found"),
        (403, {"error": {"message": "Billing is disabled for project 1."}}, "billing-disabled"),
    ],
)
def test_error_classification(status, body, kind):
    assert _classify(status, body) == kind


@pytest.mark.parametrize(
    ("alg", "purpose", "risk"),
    [
        ("RSA_DECRYPT_OAEP_2048_SHA256", Purpose.KEY_EXCHANGE, QuantumRisk.HIGH),
        ("RSA_SIGN_PSS_4096_SHA512", Purpose.SIGNATURE, QuantumRisk.MEDIUM),
        ("EC_SIGN_SECP256K1_SHA256", Purpose.SIGNATURE, QuantumRisk.MEDIUM),
        ("PQ_SIGN_SLH_DSA_SHA2_128S", Purpose.SIGNATURE, QuantumRisk.NONE),
        ("ML_KEM_768", Purpose.KEY_EXCHANGE, QuantumRisk.NONE),
        ("HMAC_SHA256", Purpose.HASH, QuantumRisk.LOW),
    ],
)
def test_kms_algorithm(alg, purpose, risk):
    _, p, _, r = kms_algorithm(alg)
    assert (p, r) == (purpose, risk)


def test_role_file_matches_permissions():
    role = pathlib.Path(__file__).parents[1] / "deploy" / "gcp" / "shorcheck-reader-role.yaml"
    listed = [ln.strip()[2:] for ln in role.read_text().splitlines() if ln.strip().startswith("- ")]
    assert listed == PERMISSIONS
    assert all(p.endswith(".list") for p in PERMISSIONS)


def test_cli_gcp(monkeypatch, tmp_path):
    import shorcheck.gcp as gcp_mod

    real = gcp_mod.scan_gcp
    monkeypatch.setattr(
        gcp_mod, "scan_gcp", lambda projects, **kw: real(projects, client=FakeClient(), **kw)
    )
    out = tmp_path / "gcp.md"
    assert cli.main(["gcp", "--project", P, "--out", str(out)]) == 0
    assert "Google Cloud report" in out.read_text()
    assert (
        cli.main(
            [
                "gcp",
                "--project",
                P,
                "--no-endpoint-check",
                "--format",
                "json",
                "--out",
                str(out),
                "--fail-on",
                "high",
            ]
        )
        == 1
    )


def test_storage_inventory(result):
    stores = {a.name: a for a in result.assets if a.type == AssetType.STORAGE}
    assert set(stores) == {
        "Cloud Storage bucket demo-uploads (eu)",
        "Cloud Storage bucket demo-secure (europe-west1)",
        "Firestore database (default) (eur3)",
        "Spanner database orders/main (regional-europe-west1)",
    }
    secure = stores["Cloud Storage bucket demo-secure (europe-west1)"]
    assert secure.properties["encryption"] == "AES-256, customer-managed key data/cmek"
    assert secure.crypto_uses[0].quantum_risk == QuantumRisk.LOW
    assert stores["Cloud Storage bucket demo-uploads (eu)"].properties["encryption"] == (
        "AES-256, Google-managed key"
    )
    # inventory only: no findings on stores
    assert not any(f.asset_id in {a.id for a in stores.values()} for f in result.findings)


def test_memorystore_and_alloydb(result):
    by_rule: dict = {}
    for f in result.findings:
        by_rule.setdefault(f.rule_id, []).append(f)
    redis = by_rule["HYG-GCP-REDIS-001"]
    assert [f.title for f in redis] == [
        "Memorystore Redis without in-transit encryption: Memorystore Redis cache (europe-west1)"
    ]
    alloy = by_rule["HYG-GCP-ALLOYDB-001"]
    assert len(alloy) == 1 and "primary" in alloy[0].title and alloy[0].severity.value == "high"
    dbs = {a.name: a for a in result.assets if a.type == AssetType.DATABASE}
    assert dbs["Memorystore Redis cluster big (europe-west1)"].properties["encrypted_in_transit"]
    assert not dbs["Memorystore Redis cache (europe-west1)"].crypto_uses


def test_markdown_lists_storage(result):
    md = render_markdown(result)
    assert "## Storage (Cloud Storage, Firestore, Spanner, Bigtable)" in md
    assert "customer-managed key data/cmek" in md


def test_google_endpoints_probed_once_each(monkeypatch):
    import shorcheck.scanner as scanner
    from shorcheck.model import Asset, Evidence, Finding, Owner, OwnerKind, ScanResult, Severity

    seen = {}
    ep = Asset(
        id="ep",
        type=AssetType.ENDPOINT,
        name="storage.googleapis.com:443",
        owner=Owner(OwnerKind.UNKNOWN, "x"),
    )
    hot = Finding(
        rule_id="PQC-TLS-001",
        title="t",
        severity=Severity.HIGH,
        quantum_risk=QuantumRisk.HIGH,
        asset_id="ep",
        owner=ep.owner,
        description="d",
        recommendation="r",
        evidence=[Evidence(method="tls", target="ep", timestamp="t", result={})],
    )

    def fake_scan(tls, ssh, **kw):
        seen["tls"] = tls
        return ScanResult("shorcheck", "0", "t0", "t1", [], {}, [ep], [hot])

    monkeypatch.setattr(scanner, "scan", fake_scan)
    res = scan_gcp([P], client=FakeClient(), only=["cloud-storage", "firestore", "spanner"])
    assert seen["tls"] == [
        ("storage.googleapis.com", 443),
        ("firestore.googleapis.com", 443),
        ("spanner.googleapis.com", 443),
    ]
    st = next(a for a in res.assets if a.type == AssetType.CLOUD_PROJECT).properties["collectors"]
    assert st["service-endpoints"]["resources"] == 3
    f = next(f for f in res.findings if f.asset_id == "ep")
    assert f.severity == Severity.LOW and f.owner.name == "Google"
    assert "Google runs this endpoint" in f.description

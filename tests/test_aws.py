"""AWS collectors, rules, report and CBOM, driven by synthetic API responses.

No network and no boto3 needed: a fake client answers the operations the
collectors call with made-up resources (account 111122223333).
"""

from __future__ import annotations

import datetime as dt
import json

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from shorcheck.aws import PERMISSIONS, scan_aws
from shorcheck.aws.client import READ_ONLY_OPS, ApiError, classify
from shorcheck.aws.collectors import COLLECTORS, kms_algorithm
from shorcheck.baseline import compare
from shorcheck.cbom import build_cbom
from shorcheck.model import AssetType, Purpose, QuantumRisk
from shorcheck.report import render_markdown

from .test_cbom import _check_integrity

ACCT = "111122223333"
EU, US = "eu-west-1", "us-east-1"
NOW = dt.datetime.now(dt.timezone.utc)


def _pem(cn: str, days: int) -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(NOW - dt.timedelta(days=1))
        .not_valid_after(NOW + dt.timedelta(days=days))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def arn(service: str, region: str, res: str) -> str:
    return f"arn:aws:{service}:{region}:{ACCT}:{res}"


ACM_WWW = arn("acm", EU, "certificate/aaaa1111-0000-0000-0000-000000000001")
ACM_OLD = arn("acm", EU, "certificate/bbbb2222-0000-0000-0000-000000000002")
ACM_CF = arn("acm", US, "certificate/cccc3333-0000-0000-0000-000000000003")
LB_OLD = arn("elasticloadbalancing", EU, "loadbalancer/app/legacy-alb/1")
LB_PQ = arn("elasticloadbalancing", EU, "loadbalancer/app/modern-alb/2")
LB_NLB = arn("elasticloadbalancing", EU, "loadbalancer/net/internal-nlb/3")

POLICIES = {
    "ELBSecurityPolicy-2016-08": {
        "SslProtocols": ["TLSv1", "TLSv1.1", "TLSv1.2"],
        "Ciphers": [
            {"Name": "ECDHE-ECDSA-AES128-GCM-SHA256", "Priority": 1},
            {"Name": "AES128-GCM-SHA256", "Priority": 2},
            {"Name": "AES128-SHA", "Priority": 3},
        ],
    },
    "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09": {
        "SslProtocols": ["TLSv1.2", "TLSv1.3"],
        "Ciphers": [
            {"Name": "TLS_AES_128_GCM_SHA256", "Priority": 1},
            {"Name": "ECDHE-ECDSA-AES128-GCM-SHA256", "Priority": 2},
        ],
    },
    "ELBSecurityPolicy-TLS13-1-2-2021-06": {
        "SslProtocols": ["TLSv1.2", "TLSv1.3"],
        "Ciphers": [{"Name": "TLS_AES_128_GCM_SHA256", "Priority": 1}],
    },
}


def _params(**values):
    return {"Parameters": [{"ParameterName": k, "ParameterValue": v} for k, v in values.items()]}


def _respond(service: str, region: str, op: str, kw: dict):
    key = (service, op)
    if key == ("ec2", "describe_regions"):
        return {
            "Regions": [{"RegionName": r, "OptInStatus": "opt-in-not-required"} for r in (EU, US)]
        }
    if region == US and service in (
        "elbv2",
        "elb",
        "apigateway",
        "apigatewayv2",
        "rds",
        "ec2",
        "acm",
    ):
        if key == ("acm", "list_certificates"):
            return {"CertificateSummaryList": [{"CertificateArn": ACM_CF}]}
        if key == ("acm", "describe_certificate"):
            return {
                "Certificate": {
                    "CertificateArn": ACM_CF,
                    "DomainName": "cdn.demo.test",
                    "Type": "AMAZON_ISSUED",
                    "Status": "ISSUED",
                    "KeyAlgorithm": "EC-prime256v1",
                    "SignatureAlgorithm": "SHA256WITHRSA",
                    "NotAfter": NOW + dt.timedelta(days=200),
                    "Issuer": "Amazon",
                    "InUseBy": ["arn:aws:cloudfront::111122223333:distribution/E1"],
                }
            }
        return {}
    if key == ("kms", "list_keys") and region == US:
        raise ApiError("AccessDeniedException", "permission-denied", "not allowed", op)
    if key == ("elbv2", "describe_load_balancers"):
        return {
            "LoadBalancers": [
                {
                    "LoadBalancerArn": LB_OLD,
                    "LoadBalancerName": "legacy-alb",
                    "Type": "application",
                    "Scheme": "internet-facing",
                    "DNSName": "legacy-alb-1.eu-west-1.elb.amazonaws.com",
                },
                {
                    "LoadBalancerArn": LB_PQ,
                    "LoadBalancerName": "modern-alb",
                    "Type": "application",
                    "Scheme": "internet-facing",
                    "DNSName": "modern-alb-2.eu-west-1.elb.amazonaws.com",
                },
                {
                    "LoadBalancerArn": LB_NLB,
                    "LoadBalancerName": "internal-nlb",
                    "Type": "network",
                    "Scheme": "internal",
                    "DNSName": "internal-nlb-3.elb.eu-west-1.amazonaws.com",
                },
            ]
        }
    if key == ("elbv2", "describe_listeners"):
        lb = kw["LoadBalancerArn"]
        if lb == LB_OLD:
            return {
                "Listeners": [
                    {
                        "ListenerArn": "l-old-443",
                        "Protocol": "HTTPS",
                        "Port": 443,
                        "SslPolicy": "ELBSecurityPolicy-2016-08",
                        "Certificates": [{"CertificateArn": ACM_WWW}],
                    },
                    {"ListenerArn": "l-old-80", "Protocol": "HTTP", "Port": 80},
                ]
            }
        if lb == LB_PQ:
            return {
                "Listeners": [
                    {
                        "ListenerArn": "l-pq-443",
                        "Protocol": "HTTPS",
                        "Port": 443,
                        "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
                        "Certificates": [{"CertificateArn": ACM_WWW}],
                    },
                ]
            }
        return {
            "Listeners": [
                {
                    "ListenerArn": "l-nlb-8443",
                    "Protocol": "TLS",
                    "Port": 8443,
                    "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-2021-06",
                    "Certificates": [{"CertificateArn": ACM_OLD}],
                },
            ]
        }
    if key == ("elbv2", "describe_listener_certificates"):
        return {"Certificates": []}
    if key == ("elbv2", "describe_ssl_policies"):
        name = kw["Names"][0]
        return {"SslPolicies": [{"SslPolicyName": name, **POLICIES[name]}]}
    if key == ("elb", "describe_load_balancers"):
        return {
            "LoadBalancerDescriptions": [
                {
                    "LoadBalancerName": "old-clb",
                    "DNSName": "old-clb-1.eu-west-1.elb.amazonaws.com",
                    "Scheme": "internet-facing",
                    "ListenerDescriptions": [
                        {
                            "Listener": {
                                "Protocol": "HTTPS",
                                "LoadBalancerPort": 443,
                                "SSLCertificateId": arn("iam", "", "server-certificate/legacy-www"),
                            },
                            "PolicyNames": ["ELBSecurityPolicy-2015-05"],
                        }
                    ],
                }
            ]
        }
    if key == ("elb", "describe_load_balancer_policies"):
        return {
            "PolicyDescriptions": [
                {
                    "PolicyName": "ELBSecurityPolicy-2015-05",
                    "PolicyTypeName": "SSLNegotiationPolicyType",
                    "PolicyAttributeDescriptions": [
                        {
                            "AttributeName": "Reference-Security-Policy",
                            "AttributeValue": "ELBSecurityPolicy-2015-05",
                        },
                        {"AttributeName": "Protocol-TLSv1", "AttributeValue": "true"},
                        {"AttributeName": "Protocol-TLSv1.2", "AttributeValue": "true"},
                        {"AttributeName": "Protocol-SSLv3", "AttributeValue": "false"},
                        {"AttributeName": "ECDHE-RSA-AES128-GCM-SHA256", "AttributeValue": "true"},
                        {"AttributeName": "DES-CBC3-SHA", "AttributeValue": "true"},
                        {"AttributeName": "AES256-SHA", "AttributeValue": "true"},
                        {"AttributeName": "RC4-SHA", "AttributeValue": "false"},
                        {"AttributeName": "Server-Defined-Cipher-Order", "AttributeValue": "true"},
                    ],
                }
            ]
        }
    if key == ("cloudfront", "list_distributions"):
        return {
            "DistributionList": {
                "Items": [
                    {
                        "Id": "E1",
                        "DomainName": "d111.cloudfront.net",
                        "Enabled": True,
                        "Aliases": {"Items": ["cdn.demo.test"]},
                        "ViewerCertificate": {
                            "ACMCertificateArn": ACM_CF,
                            "MinimumProtocolVersion": "TLSv1.2_2021",
                            "SSLSupportMethod": "sni-only",
                        },
                        "Origins": {
                            "Items": [
                                {
                                    "Id": "app",
                                    "DomainName": "origin.demo.test",
                                    "CustomOriginConfig": {
                                        "OriginProtocolPolicy": "https-only",
                                        "OriginSslProtocols": {"Items": ["TLSv1", "TLSv1.2"]},
                                    },
                                }
                            ]
                        },
                    },
                    {
                        "Id": "E2",
                        "DomainName": "d222.cloudfront.net",
                        "Enabled": True,
                        "ViewerCertificate": {
                            "CloudFrontDefaultCertificate": True,
                            "MinimumProtocolVersion": "TLSv1",
                        },
                        "Origins": {
                            "Items": [
                                {
                                    "Id": "web",
                                    "DomainName": "plain.demo.test",
                                    "CustomOriginConfig": {"OriginProtocolPolicy": "http-only"},
                                }
                            ]
                        },
                    },
                ]
            }
        }
    if key == ("apigateway", "get_domain_names"):
        return {
            "items": [
                {
                    "domainName": "api.demo.test",
                    "securityPolicy": "TLS_1_0",
                    "endpointConfiguration": {"types": ["REGIONAL"]},
                    "regionalCertificateArn": ACM_WWW,
                },
                {
                    "domainName": "pq.demo.test",
                    "securityPolicy": "SecurityPolicy_TLS13_1_2_PQ_2025_09",
                    "endpointConfiguration": {"types": ["REGIONAL"]},
                    "regionalCertificateArn": ACM_WWW,
                    "endpointAccessMode": "STRICT",
                },
            ]
        }
    if key == ("apigatewayv2", "get_domain_names"):
        return {
            "Items": [
                {
                    "DomainName": "api.demo.test",
                    "DomainNameConfigurations": [{"SecurityPolicy": "TLS_1_0"}],
                },
                {
                    "DomainName": "http.demo.test",
                    "DomainNameConfigurations": [
                        {
                            "SecurityPolicy": "TLS_1_2",
                            "EndpointType": "REGIONAL",
                            "CertificateArn": ACM_WWW,
                        }
                    ],
                },
            ]
        }
    if key == ("acm", "list_certificates"):
        assert "EC_prime256v1" in kw["Includes"]["keyTypes"]  # not only RSA_2048
        return {
            "CertificateSummaryList": [
                {"CertificateArn": ACM_WWW},
                {"CertificateArn": ACM_OLD},
                {"CertificateArn": arn("acm", EU, "certificate/pending")},
            ]
        }
    if key == ("acm", "describe_certificate"):
        a = kw["CertificateArn"]
        if a == ACM_WWW:
            return {
                "Certificate": {
                    "CertificateArn": a,
                    "DomainName": "www.demo.test",
                    "Type": "AMAZON_ISSUED",
                    "Status": "ISSUED",
                    "KeyAlgorithm": "RSA-2048",
                    "SignatureAlgorithm": "SHA256WITHRSA",
                    "NotAfter": NOW + dt.timedelta(days=300),
                    "Issuer": "Amazon",
                }
            }
        if a == ACM_OLD:
            return {
                "Certificate": {
                    "CertificateArn": a,
                    "DomainName": "old.demo.test",
                    "Type": "IMPORTED",
                    "Status": "EXPIRED",
                    "KeyAlgorithm": "RSA-1024",
                    "SignatureAlgorithm": "SHA1WITHRSA",
                    "NotAfter": NOW - dt.timedelta(days=3),
                    "Issuer": "Demo CA",
                }
            }
        return {"Certificate": {"CertificateArn": a, "Status": "PENDING_VALIDATION"}}
    if key == ("iam", "list_server_certificates"):
        return {
            "ServerCertificateMetadataList": [
                {
                    "ServerCertificateName": "legacy-www",
                    "ServerCertificateId": "ASCALEGACY",
                    "Arn": arn("iam", "", "server-certificate/legacy-www"),
                    "Expiration": NOW + dt.timedelta(days=60),
                    "UploadDate": NOW - dt.timedelta(days=900),
                }
            ]
        }
    if key == ("iam", "get_server_certificate"):
        return {"ServerCertificate": {"CertificateBody": LEGACY_PEM}}
    if key == ("kms", "list_aliases"):
        return {
            "Aliases": [
                {"AliasName": "alias/app-data", "TargetKeyId": "k-sym"},
                {"AliasName": "alias/aws/s3", "TargetKeyId": "k-aws"},
            ]
        }
    if key == ("kms", "list_keys"):
        return {"Keys": [{"KeyId": k} for k in KMS_KEYS]}
    if key == ("kms", "describe_key"):
        return {"KeyMetadata": {"KeyId": kw["KeyId"], **KMS_KEYS[kw["KeyId"]]}}
    if key == ("kms", "get_key_rotation_status"):
        return {"KeyRotationEnabled": False}
    if key == ("rds", "describe_db_clusters"):
        return {
            "DBClusters": [
                {
                    "DBClusterIdentifier": "aurora-1",
                    "Engine": "aurora-mysql",
                    "DBClusterParameterGroup": "aurora-tls",
                }
            ]
        }
    if key == ("rds", "describe_db_instances"):
        return {
            "DBInstances": [
                {
                    "DBInstanceIdentifier": "orders-pg",
                    "Engine": "postgres",
                    "PubliclyAccessible": True,
                    "CACertificateIdentifier": "rds-ca-rsa2048-g1",
                    "DBParameterGroups": [{"DBParameterGroupName": "pg-custom"}],
                },
                {
                    "DBInstanceIdentifier": "aurora-1-a",
                    "Engine": "aurora-mysql",
                    "PubliclyAccessible": False,
                    "CACertificateIdentifier": "rds-ca-2019",
                    "DBClusterIdentifier": "aurora-1",
                    "DBParameterGroups": [{"DBParameterGroupName": "default.aurora-mysql8.0"}],
                },
                {
                    "DBInstanceIdentifier": "legacy-ora",
                    "Engine": "oracle-ee",
                    "PubliclyAccessible": False,
                    "CACertificateIdentifier": "rds-ca-rsa4096-g1",
                },
            ]
        }
    if key == ("rds", "describe_db_parameters"):
        return _params(**{"rds.force_ssl": "0", "max_connections": "100"})
    if key == ("rds", "describe_db_cluster_parameters"):
        return _params(require_secure_transport="ON")
    if key == ("ec2", "describe_key_pairs"):
        return {
            "KeyPairs": [
                {
                    "KeyName": "deploy-2019",
                    "KeyType": "rsa",
                    "CreateTime": NOW - dt.timedelta(days=2000),
                },
                {"KeyName": "ops", "KeyType": "ed25519", "CreateTime": NOW - dt.timedelta(days=10)},
            ]
        }
    if key == ("s3", "list_buckets"):
        return {"Buckets": [{"Name": "open-data"}, {"Name": "locked"}, {"Name": "us-logs"}]}
    if key == ("s3", "get_bucket_location"):
        return {"LocationConstraint": None if kw["Bucket"] == "us-logs" else EU}
    if key == ("s3", "get_bucket_policy"):
        if kw["Bucket"] == "open-data":
            raise ApiError("NoSuchBucketPolicy", "error", "The bucket policy does not exist", op)
        return {"Policy": json.dumps(TLS_ONLY_POLICY)}
    if key == ("s3", "get_bucket_encryption"):
        alg = "aws:kms" if kw["Bucket"] == "locked" else "AES256"
        return {
            "ServerSideEncryptionConfiguration": {
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": alg}}]
            }
        }
    if key == ("dynamodb", "list_tables"):
        return {"TableNames": ["orders"] if region == EU else []}
    if key == ("dynamodb", "describe_table"):
        return {"Table": {"TableName": kw["TableName"], "TableStatus": "ACTIVE"}}
    raise AssertionError(f"unexpected call {service}.{op} {region} {kw}")


TLS_ONLY_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:*",
            "Resource": ["arn:aws:s3:::locked", "arn:aws:s3:::locked/*"],
            "Condition": {
                "Bool": {"aws:SecureTransport": "false"},
                "NumericLessThan": {"s3:TlsVersion": "1.2"},
            },
        }
    ],
}

LEGACY_PEM = _pem("legacy.demo.test", 60)

KMS_KEYS = {
    "k-rsa-dec": {
        "KeySpec": "RSA_3072",
        "KeyUsage": "ENCRYPT_DECRYPT",
        "KeyState": "Enabled",
        "KeyManager": "CUSTOMER",
        "Origin": "AWS_KMS",
    },
    "k-ecdh": {
        "KeySpec": "ECC_NIST_P384",
        "KeyUsage": "KEY_AGREEMENT",
        "KeyState": "Enabled",
        "KeyManager": "CUSTOMER",
        "Origin": "AWS_KMS",
    },
    "k-sign": {
        "KeySpec": "ECC_NIST_P256",
        "KeyUsage": "SIGN_VERIFY",
        "KeyState": "Enabled",
        "KeyManager": "CUSTOMER",
        "Origin": "AWS_KMS",
    },
    "k-mldsa": {
        "KeySpec": "ML_DSA_65",
        "KeyUsage": "SIGN_VERIFY",
        "KeyState": "Enabled",
        "KeyManager": "CUSTOMER",
        "Origin": "AWS_KMS",
    },
    "k-sym": {
        "KeySpec": "SYMMETRIC_DEFAULT",
        "KeyUsage": "ENCRYPT_DECRYPT",
        "KeyState": "Enabled",
        "KeyManager": "CUSTOMER",
        "Origin": "AWS_KMS",
    },
    "k-aws": {
        "KeySpec": "SYMMETRIC_DEFAULT",
        "KeyUsage": "ENCRYPT_DECRYPT",
        "KeyState": "Enabled",
        "KeyManager": "AWS",
        "Origin": "AWS_KMS",
    },
    "k-gone": {
        "KeySpec": "RSA_2048",
        "KeyUsage": "ENCRYPT_DECRYPT",
        "KeyState": "PendingDeletion",
        "KeyManager": "CUSTOMER",
        "Origin": "AWS_KMS",
    },
}


class FakeClient:
    profile = "sandbox"
    credential_source = "AWS profile sandbox"

    def __init__(self) -> None:
        self.calls = 0
        self.ops: list[str] = []

    def whoami(self):
        return {"account": ACCT, "arn": f"arn:aws:iam::{ACCT}:user/scanner"}

    def default_region(self):
        return EU

    def call(self, service, region, op, **kw):
        assert READ_ONLY_OPS.match(op), op
        self.calls += 1
        self.ops.append(f"{service}.{op}")
        return _respond(service, region, op, kw)

    def pages(self, service, region, op, key, **kw):
        data = self.call(service, region, op, **kw)
        for part in key.split("."):
            data = (data or {}).get(part)
        yield from data or []


@pytest.fixture(scope="module")
def result():
    return scan_aws(client=FakeClient(), owner="platform", probe_endpoints=False)


def _rules(result):
    return {(f.rule_id, f.asset_id.split(":", 2)[-1]): f for f in result.findings}


def test_coverage_and_partial_region(result):
    acct = next(a for a in result.assets if a.type == AssetType.CLOUD_PROJECT)
    st = acct.properties["collectors"]
    assert set(st) == set(COLLECTORS)
    assert st["kms"]["status"] == "partial"
    assert "us-east-1" in st["kms"]["failed_regions"]
    assert st["load-balancers"]["status"] == "ok"
    assert result.environment["regions"] == [EU, US]
    assert result.environment["caller_type"] == "user"
    assert ACCT not in result.environment["credentials"]


def test_load_balancer_policies(result):
    r = _rules(result)
    old = f"{EU}:elb-policy:ELBSecurityPolicy-2016-08"
    assert r[("HYG-AWS-TLS-001", old)].severity.value == "high"
    assert "AES128-GCM-SHA256" in r[("PQC-AWS-TLS-002", old)].description
    assert r[("PQC-AWS-TLS-001", old)].severity.value == "medium"
    pq = f"{EU}:elb-policy:ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
    assert not [k for k in r if k[1] == pq]
    # Internal NLB with a TLS 1.2+ non-PQ policy: only the PQ finding.
    nlb = f"{EU}:elb-policy:ELBSecurityPolicy-TLS13-1-2-2021-06"
    assert [k[0] for k in r if k[1] == nlb] == ["PQC-AWS-TLS-001"]
    fe = next(a for a in result.assets if a.name.startswith("ALB legacy-alb"))
    assert fe.properties["probe"] == "shorcheck scan legacy-alb-1.eu-west-1.elb.amazonaws.com:443"
    nlb_fe = next(a for a in result.assets if a.name.startswith("NLB internal-nlb"))
    assert "probe" not in nlb_fe.properties


def test_classic_elb(result):
    r = _rules(result)
    pol = f"{EU}:elb-classic-policy:old-clb:443"
    assert {"HYG-AWS-TLS-001", "PQC-AWS-TLS-002", "HYG-AWS-CIPHER-001", "PQC-AWS-TLS-001"} <= {
        k[0] for k in r if k[1] == pol
    }
    assert "Classic Load Balancers cannot" in r[("PQC-AWS-TLS-001", pol)].recommendation
    fe = next(a for a in result.assets if a.name.startswith("Classic ELB old-clb :443 ("))
    assert fe.properties["certificates"] == [f"aws:{ACCT}:global:iam-server-cert:legacy-www"]


def test_cloudfront(result):
    r = _rules(result)
    # TLSv1.2_2021 + PQ by default: nothing; default certificate: TLS 1.0.
    assert not [k for k in r if k[1] == "global:cloudfront-policy:TLSv1.2_2021"]
    default = "global:cloudfront-policy:(default *.cloudfront.net certificate)"
    assert [k[0] for k in r if k[1] == default] == ["HYG-AWS-TLS-001"]
    assert ("HYG-AWS-CF-ORIGIN-001", "global:cloudfront:E2") in r
    assert ("HYG-AWS-CF-ORIGIN-002", "global:cloudfront:E1") in r
    e1 = next(a for a in result.assets if a.id.endswith("cloudfront:E1"))
    assert e1.properties["probe"] == "shorcheck scan cdn.demo.test:443"
    assert e1.properties["certificates"] == [
        f"aws:{ACCT}:{US}:acm:cccc3333-0000-0000-0000-000000000003"
    ]


def test_api_gateway(result):
    r = _rules(result)
    assert ("HYG-AWS-TLS-001", f"{EU}:apigw-policy:TLS_1_0-regional") in r
    assert ("PQC-AWS-TLS-001", f"{EU}:apigw-policy:TLS_1_2-regional") in r
    assert not [k for k in r if "PQ_2025_09" in k[1]]
    domains = [
        a.name
        for a in result.assets
        if a.properties.get("service") == "apigateway" and a.type == AssetType.LB_FRONTEND
    ]
    assert len(domains) == 3  # api.demo.test counted once (REST wins over v2)


def test_certificates(result):
    r = _rules(result)
    old = f"{EU}:acm:bbbb2222-0000-0000-0000-000000000002"
    assert r[("HYG-CERT-001", old)].title == "Certificate has expired"
    assert ("HYG-CERT-003", old) in r
    www = next(a for a in result.assets if a.id.endswith("aaaa1111-0000-0000-0000-000000000001"))
    assert www.crypto_uses[1].algorithm == "sha256WithRSAEncryption"
    assert len(www.properties["used_by"]) == 5  # two ALBs, two API GW domains, one HTTP API
    assert not any("pending" in a.id for a in result.assets)


def test_kms(result):
    r = _rules(result)
    assert r[("PQC-AWS-KMS-001", f"{EU}:kms:k-rsa-dec")].severity.value == "high"
    assert "ECDH" in r[("PQC-AWS-KMS-001", f"{EU}:kms:k-ecdh")].title
    assert ("PQC-AWS-KMS-002", f"{EU}:kms:k-sign") in r
    assert r[("PQC-AWS-KMS-PQ-001", f"{EU}:kms:k-mldsa")].severity.value == "info"
    assert ("HYG-AWS-KMS-001", f"{EU}:kms:alias/app-data") in r
    assert not [k for k in r if k[1] in (f"{EU}:kms:alias/aws/s3", f"{EU}:kms:k-gone")]
    aws_key = next(a for a in result.assets if a.id.endswith("alias/aws/s3"))
    assert aws_key.owner.kind.value == "provider"


def test_rds(result):
    r = _rules(result)
    pg = r[("HYG-AWS-RDS-001", f"{EU}:rds:orders-pg")]
    assert pg.severity.value == "high" and "rds.force_ssl = 0" in pg.description
    assert ("HYG-AWS-RDS-002", f"{EU}:rds:aurora-1-a") in r
    assert ("HYG-AWS-RDS-001", f"{EU}:rds:aurora-1-a") not in r  # cluster group: ON
    ora = next(a for a in result.assets if a.id.endswith("rds:legacy-ora"))
    assert ora.properties["tls_enforced"] is None


def test_ec2_key_pairs(result):
    r = _rules(result)
    assert r[("PQC-AWS-SSHKEY-001", f"{EU}:ec2-key-pair:deploy-2019")].severity.value == "low"
    assert r[("PQC-AWS-SSHKEY-001", f"{EU}:ec2-key-pair:ops")].severity.value == "info"


def test_report(result):
    md = render_markdown(result)
    assert md.startswith("# shorcheck AWS report")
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
    assert "TLS 1.0 / PQ **no**" in md
    assert "rds-ca-2019 (**expired**)" in md
    assert "partial" in md


def test_cbom(result):
    bom = build_cbom(result)
    _check_integrity(bom)
    names = {c["name"] for c in bom["components"]}
    assert any(n.startswith("ML-DSA") for n in names)
    assert any(s["name"].startswith("CloudFront E1") for s in bom["services"])
    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert props["shorcheck:scan-type"] == "aws"


def test_baseline_across_scans(result, tmp_path):
    path = tmp_path / "b.json"
    path.write_text(result.to_json())
    again = scan_aws(client=FakeClient(), owner="platform", probe_endpoints=False)
    summary = compare(again, json.loads(path.read_text()) | {"_file": str(path)})
    assert (summary["new"], summary["updated"], summary["fixed"]) == (0, 0, [])


@pytest.mark.parametrize(
    "spec,usage,label,risk",
    [
        ("RSA_2048", "ENCRYPT_DECRYPT", "RSA-2048 decryption", QuantumRisk.HIGH),
        ("RSA_4096", "SIGN_VERIFY", "RSA-4096 signing", QuantumRisk.MEDIUM),
        ("ECC_NIST_P521", "KEY_AGREEMENT", "ECDH P521 key agreement", QuantumRisk.HIGH),
        ("ECC_NIST_EDWARDS25519", "SIGN_VERIFY", "Ed25519 signing", QuantumRisk.MEDIUM),
        ("ML_KEM_768", "ENCAPSULATE_DECAPSULATE", "ML-KEM-768", QuantumRisk.NONE),
        ("HMAC_256", "GENERATE_VERIFY_MAC", "HMAC-SHA256", QuantumRisk.LOW),
    ],
)
def test_kms_algorithm(spec, usage, label, risk):
    got = kms_algorithm(spec, usage)
    assert (got[0], got[3]) == (label, risk)
    if risk == QuantumRisk.HIGH:
        assert got[1] == Purpose.KEY_EXCHANGE


def test_read_only_guard():
    assert READ_ONLY_OPS.match("describe_key")
    for op in ("create_key", "delete_listener", "put_key_policy", "modify_db_instance"):
        assert not READ_ONLY_OPS.match(op)
    assert classify("AccessDeniedException") == "permission-denied"
    assert classify("OptInRequired") == "region-disabled"
    assert all(p.split(":")[1].startswith(("Describe", "List", "Get", "GET")) for p in PERMISSIONS)


def test_credentials_error_is_reported():
    class Broken(FakeClient):
        def whoami(self):
            from shorcheck.aws.client import CredentialsError

            raise CredentialsError("no credentials found")

    res = scan_aws(client=Broken())
    assert res.environment["errors"] == {"default": "no credentials found"}
    assert res.findings == []


def test_scp_denied_regions_are_skipped_not_failed():
    class Scp(FakeClient):
        def call(self, service, region, op, **kw):
            if region == US and service == "ec2" and op == "describe_key_pairs":
                raise ApiError(
                    "UnauthorizedOperation",
                    classify(
                        "UnauthorizedOperation", "with an explicit deny in a service control policy"
                    ),
                    "denied",
                    op,
                )
            return super().call(service, region, op, **kw)

    res = scan_aws(client=Scp(), only=["ec2-key-pairs"])
    st = next(a for a in res.assets if a.type == AssetType.CLOUD_PROJECT).properties["collectors"]
    assert st["ec2-key-pairs"]["status"] == "ok"
    assert "denied by an organization SCP: us-east-1" in st["ec2-key-pairs"]["note"]


def test_caller_arn_is_redacted():
    from shorcheck.aws.client import redact

    msg = (
        "User: arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Dev_abc/jane.doe@example.com "
        "is not authorized"
    )
    assert redact(msg) == "User: the caller is not authorized"


def test_s3_website_origin_gets_its_own_rule():
    from shorcheck.aws.rules import cloudfront_origins
    from shorcheck.model import Asset, Evidence, Owner, OwnerKind

    fe = Asset(
        "aws:1:global:cloudfront:E9",
        AssetType.LB_FRONTEND,
        "CloudFront E9",
        Owner(OwnerKind.TEAM, "web"),
        evidence=[Evidence("m", "t", "now", {})],
        properties={
            "service": "cloudfront",
            "origins": [
                {
                    "domain": "site.s3-website-eu-west-1.amazonaws.com",
                    "protocol_policy": "http-only",
                }
            ],
        },
    )
    (f,) = cloudfront_origins(fe)
    assert f.rule_id == "HYG-AWS-CF-ORIGIN-003" and f.severity.value == "medium"
    assert "Origin Access Control" in f.recommendation


def test_s3_buckets_and_tls_policy(result):
    s3 = {
        a.properties["bucket"]: a
        for a in result.assets
        if a.type == AssetType.STORAGE and a.properties["service"] == "s3"
    }
    assert set(s3) == {"open-data", "locked", "us-logs"}  # every region by default
    assert s3["locked"].properties["tls_required"] is True
    assert s3["locked"].properties["min_tls_required"] == "1.2"
    assert s3["locked"].properties["encryption"] == "SSE-KMS (AES-256)"
    assert s3["open-data"].properties["tls_required"] is False
    assert s3["us-logs"].properties["region"] == US
    found = [f for f in result.findings if f.rule_id == "HYG-AWS-S3-001"]
    assert [f.title for f in found] == ["S3 bucket accepts requests without TLS: open-data"]
    assert "aws:SecureTransport" in found[0].recommendation


def test_s3_follows_the_region_selection():
    res = scan_aws(client=FakeClient(), regions=[EU], only=["s3"], probe_endpoints=False)
    names = {a.properties.get("bucket") for a in res.assets if a.type == AssetType.STORAGE}
    assert names == {"open-data", "locked"}


def test_s3_policy_parsing():
    from shorcheck.aws.collectors import s3_policy_tls

    assert s3_policy_tls(json.dumps(TLS_ONLY_POLICY)) == (True, "1.2")
    allow = {
        "Statement": {"Effect": "Allow", "Condition": {"Bool": {"aws:SecureTransport": "false"}}}
    }
    assert s3_policy_tls(allow) == (False, None)
    listed = {
        "Statement": [{"Effect": "Deny", "Condition": {"Bool": {"aws:securetransport": ["false"]}}}]
    }
    assert s3_policy_tls(listed) == (True, None)
    assert s3_policy_tls("not json") == (False, None)


def test_dynamodb_tables(result):
    tables = [
        a
        for a in result.assets
        if a.type == AssetType.STORAGE and a.properties["service"] == "dynamodb"
    ]
    assert [a.name for a in tables] == [f"DynamoDB table orders ({EU})"]
    assert tables[0].crypto_uses[0].quantum_risk.value == "low"


def test_service_endpoints_are_probed_once_per_region(monkeypatch):
    import shorcheck.scanner as scanner
    from shorcheck.model import ScanResult

    seen = {}

    def fake_scan(tls, ssh, **kw):
        seen["tls"] = tls
        return ScanResult("shorcheck", "0", "t0", "t1", [], {}, [], [])

    monkeypatch.setattr(scanner, "scan", fake_scan)
    res = scan_aws(client=FakeClient(), only=["s3", "dynamodb"])
    assert seen["tls"] == [
        ("s3.eu-west-1.amazonaws.com", 443),
        ("s3.us-east-1.amazonaws.com", 443),
        ("dynamodb.eu-west-1.amazonaws.com", 443),
    ]
    st = next(a for a in res.assets if a.type == AssetType.CLOUD_PROJECT).properties["collectors"]
    assert st["service-endpoints"]["resources"] == 3


def _accounts(monkeypatch, mapping):
    import shorcheck.aws as aws_mod

    def factory(profile=None, session=None):
        client = FakeClient()
        acct = mapping[profile]
        client.profile = profile
        client.whoami = lambda: {"account": acct, "arn": f"arn:aws:iam::{acct}:user/scanner"}
        return client

    monkeypatch.setattr(aws_mod, "AwsClient", factory)


def test_several_accounts_in_one_result(monkeypatch):
    from shorcheck.aws import scan_aws_accounts

    _accounts(monkeypatch, {"deploy": "111111111111", "data": "222222222222"})
    res = scan_aws_accounts(["deploy", "data"], regions=[EU], probe_endpoints=False)
    assert res.targets == ["aws://111111111111", "aws://222222222222"]
    projects = [a for a in res.assets if a.type == AssetType.CLOUD_PROJECT]
    assert [a.properties["account"] for a in projects] == ["111111111111", "222222222222"]
    assert len({a.id for a in res.assets}) == len(res.assets)  # no clashes between accounts
    assert all(f.properties["aws_profile"] in ("deploy", "data") for f in res.findings)
    per = {a["profile"]: a["findings"] for a in res.environment["accounts"]}
    assert per["deploy"] == per["data"] > 0
    assert sum(per.values()) == len(res.findings)
    assert "## Coverage" in render_markdown(res)
    keys = [a.name for a in res.assets if a.type == AssetType.KEY]
    assert any(n.endswith(" · deploy") for n in keys) and any(n.endswith(" · data") for n in keys)
    assert len(set(keys)) == len(keys)  # the same key in both accounts reads differently


def test_same_account_twice_is_read_once(monkeypatch):
    from shorcheck.aws import scan_aws_accounts

    _accounts(monkeypatch, {"deploy": "111111111111", "deploy-admin": "111111111111"})
    res = scan_aws_accounts(["deploy", "deploy-admin"], regions=[EU], probe_endpoints=False)
    assert res.targets == ["aws://111111111111"]
    assert any("same account" in n for n in res.environment["notes"])


def test_unknown_profile_says_how_to_find_the_names(monkeypatch, tmp_path):
    pytest.importorskip("boto3")
    from shorcheck.aws.client import AwsClient, CredentialsError

    empty = tmp_path / "config"
    empty.write_text("")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(empty))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(empty))
    with pytest.raises(CredentialsError, match="aws configure list-profiles"):
        AwsClient(profile="no-such-profile")


def test_endpoint_findings_have_their_own_source_label():
    from shorcheck.htmlreport import _source_label
    from shorcheck.model import Evidence, Finding, Owner, OwnerKind, Severity

    def f(**props):
        return Finding(
            rule_id="HYG-TLS-003",
            title="t",
            severity=Severity.LOW,
            quantum_risk=QuantumRisk.HIGH,
            asset_id="a",
            owner=Owner(OwnerKind.PROVIDER, "AWS"),
            description="d",
            recommendation="r",
            evidence=[Evidence(method="m", target="t", timestamp="t", result={})],
            properties={"scan": "aws", **props},
        )

    assert _source_label(f(aws_service_endpoint=True)) == "AWS service endpoints"
    assert _source_label(f(aws_profile="data")) == "AWS · data"
    assert _source_label(f()) == "AWS"
    assert _source_label(f(gcp_service_endpoint=True)) == "Google service endpoints"

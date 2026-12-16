"""Dependency scan, discovery of hosts and clouds, and the merged project scan."""

import json
import shutil
import subprocess

import pytest

from shorcheck import cli
from shorcheck.baseline import compare, load_baseline
from shorcheck.cbom import build_cbom
from shorcheck.codescan import deps as depscan
from shorcheck.codescan import scan_code
from shorcheck.codescan.discover import clean_host, discover_file
from shorcheck.htmlreport import _JS, build_view, render_html
from shorcheck.model import ScanResult
from shorcheck.project import merge, split
from shorcheck.report import render_markdown

# --- dependency parsers ------------------------------------------------------------


def _names(kind, text):
    found, _ = depscan.parse(kind, text)
    return {(d.name, d.version) for d in found}


def test_requirements_and_pyproject():
    assert _names("requirements", "Cryptography==42.0.5  # pinned\npyjwt>=2\n-r other.txt\n") == {
        ("cryptography", "42.0.5"),
        ("pyjwt", ""),
    }
    pyproject = """
[project]
name = "svc"
dependencies = [
    "pycryptodome>=3.20",
    "requests",
]
[project.optional-dependencies]
aws = ["boto3>=1.34"]
[tool.poetry.dependencies]
python = "^3.11"
PyNaCl = "1.5.0"
"""
    assert _names("pyproject", pyproject) == {
        ("pycryptodome", ""),
        ("requests", ""),
        ("boto3", ""),
        ("pynacl", "1.5.0"),
    }


def test_node_lockfiles():
    pkg = json.dumps({"dependencies": {"jose": "^5"}, "devDependencies": {"crypto-js": "4.2.0"}})
    assert _names("package-json", pkg) == {("jose", ""), ("crypto-js", "")}
    lock = json.dumps(
        {
            "packages": {
                "": {},
                "node_modules/elliptic": {"version": "6.5.4"},
                "node_modules/a/node_modules/@noble/curves": {"version": "1.4.0"},
            }
        }
    )
    assert _names("package-lock", lock) == {("elliptic", "6.5.4"), ("@noble/curves", "1.4.0")}
    yarn = '"node-forge@^1.3.0", node-forge@1.3.1:\n  version "1.3.1"\n'
    assert _names("yarn-lock", yarn) == {("node-forge", "1.3.1")}


def test_go_mod_and_go_version():
    found, go = depscan.parse(
        "go-mod",
        "module x\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/crypto v0.21.0\n"
        "\tgithub.com/golang-jwt/jwt/v5 v5.2.0 // indirect\n)\n",
    )
    assert {(d.name, d.indirect) for d in found} == {
        ("golang.org/x/crypto", False),
        ("github.com/golang-jwt/jwt", True),
    }
    assert go[0] == 22
    hit = depscan.go_tls_hit(go)
    assert hit.rule_id == "PQC-DEP-TLS-001" and "1.24" in hit.note
    _, go = depscan.parse("go-mod", "module x\ngo 1.22\ntoolchain go1.24.2\n")
    assert depscan.go_tls_hit(go).rule_id is None  # the toolchain line wins


def test_maven_gradle_cargo():
    pom = (
        "<project><dependencies><dependency><groupId>org.bouncycastle</groupId>"
        "<artifactId>bcprov-jdk15on</artifactId><version>1.70</version></dependency>"
        "</dependencies></project>"
    )
    assert _names("pom", pom) == {("org.bouncycastle:bcprov-jdk15on", "1.70")}
    gradle = 'implementation("com.nimbusds:nimbus-jose-jwt:9.37")\nfoo("a:b")\n'
    assert _names("gradle", gradle) == {("com.nimbusds:nimbus-jose-jwt", "9.37")}
    cargo = '[package]\nname = "x"\n[dependencies]\nring = "0.17"\nserde = { version = "1" }\n'
    assert _names("cargo-toml", cargo) == {("ring", ""), ("serde", "")}


def test_malformed_manifest_is_ignored():
    assert depscan.parse("package-json", "{not json") == ([], None)


# --- the dependency scan inside the code scan --------------------------------------


def _repo(tmp_path, files):
    repo = tmp_path / "svc"
    for rel, text in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return repo


def test_code_scan_lists_crypto_libraries_and_flags_replacements(tmp_path):
    repo = _repo(
        tmp_path,
        {
            "requirements.txt": "cryptography==42.0.5\npycrypto==2.6.1\nflask\n",
            "package.json": json.dumps({"dependencies": {"crypto-js": "^4"}}),
            "package-lock.json": json.dumps(
                {
                    "packages": {
                        "node_modules/crypto-js": {"version": "4.2.0"},
                        "node_modules/node-forge": {"version": "1.3.1"},
                    }
                }
            ),
            "tests/requirements.txt": "pycrypto==2.6.1\n",
        },
    )
    r = scan_code([str(repo)])
    deps = next(a for a in r.assets if a.type.value == "repository").properties["dependencies"]
    assert deps["packages"] == 5 and deps["crypto_libraries"] == 4
    dep_findings = {(f.title, f.properties["path"], f.severity.value) for f in r.findings}
    assert (
        "Crypto dependency to replace: pycrypto 2.6.1 (PyPI)",
        "requirements.txt",
        "medium",
    ) in dep_findings
    # declared in package.json: reported there, with the version from the lockfile
    assert (
        "Crypto dependency to replace: crypto-js 4.2.0 (npm)",
        "package.json",
        "medium",
    ) in dep_findings
    # one finding per package: the test copy of requirements.txt adds nothing
    assert not any(p == "tests/requirements.txt" for _, p, _ in dep_findings)
    uses = {c.algorithm: c for a in r.assets for c in a.crypto_uses}
    lib = uses["node-forge 1.3.1 (npm)"]
    assert lib.purpose.value == "library" and "lockfile" in lib.evidence[0].result["note"]
    assert "cryptography 42.0.5 (PyPI)" in uses


def test_cbom_has_library_components(tmp_path):
    repo = _repo(tmp_path, {"requirements.txt": "cryptography==42.0.5\n"})
    bom = build_cbom(scan_code([str(repo)]))
    libs = [c for c in bom["components"] if c["type"] == "library"]
    assert libs == [
        {
            "type": "library",
            "bom-ref": "lib/pkg:pypi/cryptography@42.0.5",
            "name": "cryptography",
            "purl": "pkg:pypi/cryptography@42.0.5",
            "version": "42.0.5",
            "properties": [{"name": "shorcheck:quantum-risk", "value": "medium"}],
        }
    ]


# --- discovery ---------------------------------------------------------------------


def test_clean_host_rejects_placeholders():
    assert clean_host("api.acme.io") == "api.acme.io"
    for bad in (
        "example.com",
        "app.example.com",
        "{{ .Values.host }}",
        "*.acme.io",
        "10.0.0.1",
        "svc.default.svc.cluster.local",
        "localhost",
        "${HOST}",
    ):
        assert clean_host(bad) is None, bad


def test_discover_ingress_terraform_and_clouds():
    ingress = (
        "apiVersion: networking.k8s.io/v1\nkind: Ingress\nspec:\n  tls:\n    - hosts:\n"
        "        - api.acme.io\n        - www.acme.io\n  rules:\n    - host: api.acme.io\n"
    )
    d = discover_file("deploy/ingress.yaml", ingress)
    assert set(d.hosts) == {"api.acme.io", "www.acme.io"}
    tf = 'provider "aws" {\n  region = "eu-west-1"\n}\nresource "aws_acm_certificate" "c" {\n  domain_name = "shop.acme.io"\n}\n'
    d = discover_file("infra/main.tf", tf)
    assert d.hosts == {"shop.acme.io": "infra/main.tf:5"}
    assert d.aws == ["infra/main.tf"] and d.aws_regions == ["eu-west-1"]
    d = discover_file(".firebaserc", '{"projects": {"default": "acme-prod"}}')
    assert d.gcp == [".firebaserc"] and d.gcp_projects == ["acme-prod"]
    # an ordinary YAML file with a "host:" key is not deployment config
    assert discover_file("config/db.yaml", "host: db.acme.io\n").hosts == {}


def test_code_scan_records_discoveries_from_production_files_only(tmp_path):
    repo = _repo(
        tmp_path,
        {
            "k8s/ingress.yaml": "kind: Ingress\nspec:\n  rules:\n    - host: api.acme.io\n",
            "tests/k8s/ingress.yaml": "kind: Ingress\nspec:\n  rules:\n    - host: test.acme.io\n",
            "requirements.txt": "boto3\n",
        },
    )
    r = scan_code([str(repo)])
    found = next(a for a in r.assets if a.type.value == "repository").properties["discovered"]
    assert [h["host"] for h in found["hosts"]] == ["api.acme.io"]
    assert found["aws"] == ["boto3 (dependency)"]


# --- the project scan --------------------------------------------------------------


def _endpoint_result(tls, ssh, **kw):
    return ScanResult("shorcheck", "0", "t0", "t1", [f"tls://{h}:{p}" for h, p in tls], {}, [], [])


def test_project_scan_without_a_terminal_asks_nothing_and_says_what_it_skipped(
    tmp_path, monkeypatch
):
    repo = _repo(
        tmp_path,
        {
            "k8s/ingress.yaml": "kind: Ingress\nspec:\n  rules:\n    - host: api.acme.io\n",
            "infra/main.tf": 'provider "aws" {}\n',
            "app.py": "import hashlib\nhashlib.md5(b'x')\n",
        },
    )
    monkeypatch.setattr(cli, "scan", lambda *a, **k: pytest.fail("probed a host unasked"))
    out = tmp_path / "r.json"
    assert cli.main([str(repo), "--out", str(out)]) == 0
    data = json.loads(out.read_text())
    assert data["environment"]["scan_type"] == "project"
    cov = {c["check"]: c for c in data["environment"]["coverage"]}
    assert cov["Code"]["status"] == "done"
    assert (
        cov["Live endpoints"]["status"] == "skipped" and "--yes" in cov["Live endpoints"]["detail"]
    )
    assert cov["AWS"]["status"] == "skipped" and "--aws-profile" in cov["AWS"]["detail"]
    assert "no sign of Google Cloud" in cov["Google Cloud"]["detail"]


def test_project_scan_with_yes_checks_discovered_and_given_hosts(tmp_path, monkeypatch):
    repo = _repo(
        tmp_path, {"k8s/ingress.yaml": "kind: Ingress\nspec:\n  rules:\n    - host: api.acme.io\n"}
    )
    seen = {}

    def fake_scan(tls, ssh, **kw):
        seen["tls"] = tls
        return _endpoint_result(tls, ssh)

    monkeypatch.setattr(cli, "scan", fake_scan)
    out = tmp_path / "r.json"
    assert cli.main([str(repo), "-y", "--host", "www.acme.io", "--out", str(out)]) == 0
    assert seen["tls"] == [("www.acme.io", 443), ("api.acme.io", 443)]
    cov = {c["check"]: c for c in json.loads(out.read_text())["environment"]["coverage"]}
    assert cov["Live endpoints"]["status"] == "done"


def test_project_scan_asks_in_a_terminal(tmp_path, monkeypatch):
    repo = _repo(
        tmp_path,
        {
            "k8s/ingress.yaml": "kind: Ingress\nspec:\n  rules:\n    - host: api.acme.io\n",
            "infra/main.tf": 'provider "aws" {\n  region = "eu-west-1"\n}\n',
        },
    )
    answers = iter(["n", "sandbox", ""])  # no to hosts, profile "sandbox", default regions
    monkeypatch.setattr(cli, "_interactive", lambda: True)
    monkeypatch.setattr(cli, "_ask", lambda q, default="": next(answers) or default)
    monkeypatch.setattr(cli, "scan", lambda *a, **k: pytest.fail("probed after a no"))
    called = {}

    def fake_aws(profile=None, regions=None, owner=None, only=None, **kw):
        called.update(profile=profile, regions=regions)
        return ScanResult("shorcheck", "0", "t0", "t1", [], {"scan_type": "aws"}, [], [])

    import shorcheck.aws

    monkeypatch.setattr(shorcheck.aws, "scan_aws", fake_aws)
    monkeypatch.setattr(shorcheck.aws, "known_profiles", lambda: ["sandbox"])
    out = tmp_path / "r.json"
    assert cli.main([str(repo), "--out", str(out)]) == 0
    assert called == {"profile": "sandbox", "regions": ["eu-west-1"]}
    cov = {c["check"]: c for c in json.loads(out.read_text())["environment"]["coverage"]}
    assert cov["Live endpoints"]["detail"] == "you chose not to"
    assert cov["AWS"]["status"] == "done"


def test_code_only_skips_everything_else(tmp_path, monkeypatch):
    repo = _repo(
        tmp_path, {"k8s/ingress.yaml": "kind: Ingress\nspec:\n  rules:\n    - host: api.acme.io\n"}
    )
    monkeypatch.setattr(cli, "_interactive", lambda: True)
    monkeypatch.setattr(cli, "_ask", lambda *a, **k: pytest.fail("asked"))
    out = tmp_path / "r.json"
    assert cli.main([str(repo), "-y", "--code-only", "--out", str(out)]) == 0
    cov = json.loads(out.read_text())["environment"]["coverage"]
    assert [c["status"] for c in cov if c["check"] != "Code"] == ["skipped"] * 4


def test_merged_report_renders_in_every_format(tmp_path):
    repo = _repo(
        tmp_path,
        {"app.py": "import hashlib\nhashlib.md5(b'x')\n", "requirements.txt": "pycrypto==2.6.1\n"},
    )
    code = scan_code([str(repo)])
    ep = ScanResult("shorcheck", "0", "t0", "t1", ["tls://a.acme.io:443"], {}, [], [])
    cov = [
        {"check": "Code", "status": "done", "detail": "1 file"},
        {"check": "AWS", "status": "skipped", "detail": "no profile given"},
    ]
    result = merge([code, ep], cov)
    assert [p.environment["scan_type"] for p in split(result)] == ["code", "endpoints"]
    view = build_view(result)
    assert view["scan_label"] == "Project" and view["coverage"][1]["status"] == "skipped"
    assert {f["source"] for f in view["findings"]} == {"Code", "Dependencies"}
    md = render_markdown(result)
    assert md.startswith("# shorcheck project report") and "| AWS | skipped |" in md
    assert "## Code: " in md
    assert render_html(result).startswith("<!DOCTYPE html>")
    assert cli._render(result, "sarif").startswith("{")
    assert "pkg:pypi/pycrypto@2.6.1" in cli._render(result, "cbom")
    # diff mode against a project baseline
    base = tmp_path / "b.json"
    base.write_text(result.to_json())
    again = merge([scan_code([str(repo)]), ep], cov)
    summary = compare(again, load_baseline(base))
    assert summary["new"] == 0 and summary["unchanged"] == len(again.findings)


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_report_script_parses(tmp_path):
    path = tmp_path / "page.js"
    path.write_text(_JS)
    subprocess.run(["node", "--check", str(path)], check=True, capture_output=True)


def test_own_reports_are_not_scanned_again(tmp_path):
    repo = _repo(tmp_path, {"app.py": "import hashlib\nhashlib.md5(b'x')\n"})
    first = scan_code([str(repo)])
    (repo / "shorcheck-svc.html").write_text(render_html(first))
    (repo / "scan.json").write_text(first.to_json())
    (repo / "report.md").write_text(render_markdown(first))
    again = scan_code([str(repo)])
    stats = next(a for a in again.assets if a.type.value == "repository").properties
    assert stats["files_scanned"] == 1 and stats["skipped"]["shorcheck_reports"] == 3
    assert len(again.findings) == len(first.findings)


# --- Terraform: S3, RDS, DynamoDB, KMS, ACM ----------------------------------------

TF_DATA = """
resource "aws_s3_bucket" "uploads" {
  bucket = "acme-uploads"
}
resource "aws_dynamodb_table" "orders" {
  name = "orders"
}
resource "aws_db_parameter_group" "pg" {
  family = "postgres16"
  parameter {
    name  = "rds.force_ssl"
    value = "0"
  }
}
resource "aws_db_instance" "main" {
  ca_cert_identifier = "rds-ca-rsa2048-g1"
}
resource "aws_kms_key" "wrap" {
  customer_master_key_spec = "RSA_3072"
  key_usage                = "ENCRYPT_DECRYPT"
}
resource "aws_kms_key" "sign" {
  customer_master_key_spec = "ML_DSA_65"
  key_usage                = "SIGN_VERIFY"
}
"""

TLS_ONLY_TF = """
data "aws_iam_policy_document" "tls_only" {
  statement {
    effect = "Deny"
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}
"""


def test_terraform_aws_data_settings(tmp_path):
    repo = _repo(tmp_path, {"infra/main.tf": TF_DATA})
    r = scan_code([str(repo)])
    titles = sorted(f.title for f in r.findings)
    assert titles == [
        "Classical key agreement or key transport in code: RSA_3072 (ENCRYPT_DECRYPT)",
        "Database connection without enforced TLS: rds.force_ssl = 0",
        "Post-quantum algorithm in use: ML_DSA_65",
        "S3 bucket without a TLS-only policy in Terraform: aws_s3_bucket.uploads",
    ]
    uses = {c.algorithm for a in r.assets for c in a.crypto_uses}
    assert {"AES-256 (S3 at rest)", "AES-256 (DynamoDB at rest)"} <= uses
    assert "RSA (RDS server CA rds-ca-rsa2048-g1)" in uses


def test_tls_only_policy_anywhere_in_the_repo_clears_the_s3_finding(tmp_path):
    repo = _repo(tmp_path, {"infra/main.tf": TF_DATA, "infra/policy.tf": TLS_ONLY_TF})
    r = scan_code([str(repo)])
    assert not any(f.rule_id == "HYG-CODE-S3-001" for f in r.findings)


TF_GCP = """
resource "google_sql_database_instance" "main" {
  name             = "main"
  database_version = "POSTGRES_16"
  settings {
    tier = "db-custom-2-7680"
    ip_configuration {
      ipv4_enabled = true
      ssl_mode     = "ALLOW_UNENCRYPTED_AND_ENCRYPTED"
    }
  }
}

resource "google_sql_database_instance" "safe" {
  name = "safe"
  settings {
    ip_configuration {
      ssl_mode = "ENCRYPTED_ONLY"
    }
  }
}

resource "google_redis_instance" "cache" {
  name           = "cache"
  memory_size_gb = 1
}

resource "google_redis_instance" "sessions" {
  name                    = "sessions"
  memory_size_gb          = 1
  transit_encryption_mode = "SERVER_AUTHENTICATION"
}

resource "google_alloydb_instance" "primary" {
  instance_id   = "primary"
  instance_type = "PRIMARY"
  client_connection_config {
    ssl_config {
      ssl_mode = "ENCRYPTED_ONLY"
    }
  }
}

resource "google_kms_crypto_key" "wrap" {
  name     = "wrap"
  purpose  = "ASYMMETRIC_DECRYPT"
  version_template {
    algorithm = "RSA_DECRYPT_OAEP_3072_SHA256"
  }
}

resource "google_kms_crypto_key" "pq" {
  name    = "pq"
  purpose = "ASYMMETRIC_SIGN"
  version_template {
    algorithm = "PQ_SIGN_ML_DSA_65"
  }
}

resource "google_storage_bucket" "uploads" {
  name     = "uploads"
  location = "EU"
}

resource "google_firestore_database" "default" {
  name        = "(default)"
  location_id = "eur3"
  type        = "FIRESTORE_NATIVE"
}
"""


def test_terraform_gcp_data_settings(tmp_path):
    repo = _repo(tmp_path, {"infra/main.tf": TF_GCP})
    r = scan_code([str(repo)])
    titles = sorted(f.title for f in r.findings)
    assert titles == [
        "Classical key agreement or key transport in code: RSA_DECRYPT_OAEP_3072_SHA256 "
        "(Cloud KMS)",
        "Database connection without enforced TLS: ssl_mode = "
        "ALLOW_UNENCRYPTED_AND_ENCRYPTED, transit_encryption_mode not set",
        "Post-quantum algorithm in use: PQ_SIGN_ML_DSA_65",
    ]
    uses = {c.algorithm for a in r.assets for c in a.crypto_uses}
    assert {"AES-256 (Cloud Storage at rest)", "AES-256 (Firestore at rest)"} <= uses


def test_project_scan_several_aws_accounts(tmp_path, monkeypatch):
    repo = _repo(tmp_path, {"infra/main.tf": 'provider "aws" {\n  region = "eu-west-1"\n}\n'})
    # a typo is asked again; then two accounts, default regions
    answers = iter(["dploy", "deploy, data", ""])
    monkeypatch.setattr(cli, "_interactive", lambda: True)
    monkeypatch.setattr(cli, "_ask", lambda q, default="": next(answers) or default)
    scanned = []

    def fake_aws(profile=None, regions=None, owner=None, only=None, **kw):
        scanned.append(profile)
        acct = {"deploy": "111111111111", "data": "222222222222"}[profile]
        env = {"scan_type": "aws", "regions": regions}
        if profile == "data":
            env["errors"] = {"data": "token expired: run aws sso login"}
            return ScanResult("shorcheck", "0", "t0", "t1", ["aws://unknown"], env, [], [])
        return ScanResult("shorcheck", "0", "t0", "t1", [f"aws://{acct}"], env, [], [])

    import shorcheck.aws

    monkeypatch.setattr(shorcheck.aws, "scan_aws", fake_aws)
    monkeypatch.setattr(shorcheck.aws, "known_profiles", lambda: ["deploy", "data"])
    out = tmp_path / "r.json"
    assert cli.main([str(repo), "--out", str(out)]) == 0
    assert scanned == ["deploy", "data"]
    cov = {c["check"]: c for c in json.loads(out.read_text())["environment"]["coverage"]}
    assert cov["AWS · deploy"]["status"] == "done"
    assert "account 111111111111" in cov["AWS · deploy"]["detail"]
    assert cov["AWS · data"]["status"] == "failed"
    assert "aws sso login" in cov["AWS · data"]["detail"]


def test_split_names():
    assert cli._split_names(["a, b", "c a", ""]) == ["a", "b", "c"]


def test_warns_when_scanning_shorcheck_itself(tmp_path, capsys):
    repo = _repo(tmp_path, {"pyproject.toml": '[project]\nname = "shorcheck"\n'})
    out = tmp_path / "r.json"
    assert cli.main([str(repo), "--code-only", "--out", str(out)]) == 0
    assert "shorcheck's own repository" in capsys.readouterr().err

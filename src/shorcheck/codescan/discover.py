"""What a repository says about where it runs: its own hostnames and its cloud.

The code scan reads every file anyway; this module picks out, from production
deployment config only:

* hostnames the project serves: Kubernetes Ingress / Gateway / HTTPRoute hosts,
  Istio hosts, cert-manager ``dnsNames``, Helm values ``hosts``, Terraform
  ``domain_name`` / ``domains`` / ``subject_alternative_names``, nginx
  ``server_name``, Serverless ``domainName`` and a GitHub Pages ``CNAME`` file;
* signs that it deploys to AWS or Google Cloud, with the regions and project IDs
  named in that config.

Nothing here is contacted: the CLI shows what was found and asks before it
probes a host or reads a cloud account. Third-party URLs the code merely calls
(``api.stripe.com``) are not collected: they are someone else's endpoints.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath


@dataclass
class Discovery:
    hosts: dict[str, str] = field(default_factory=dict)  # host -> "file:line" (first seen)
    aws: list[str] = field(default_factory=list)  # evidence ("terraform/main.tf", ...)
    aws_regions: list[str] = field(default_factory=list)
    gcp: list[str] = field(default_factory=list)
    gcp_projects: list[str] = field(default_factory=list)

    def merge(self, other: Discovery) -> None:
        for h, where in other.hosts.items():
            self.hosts.setdefault(h, where)
        for name in ("aws", "aws_regions", "gcp", "gcp_projects"):
            mine = getattr(self, name)
            for x in getattr(other, name):
                if x not in mine:
                    mine.append(x)

    def as_dict(self) -> dict:
        return {
            "hosts": [{"host": h, "where": w} for h, w in sorted(self.hosts.items())][:50],
            "aws": self.aws[:10],
            "aws_regions": self.aws_regions[:10],
            "gcp": self.gcp[:10],
            "gcp_projects": self.gcp_projects[:10],
        }


_PLACEHOLDER_SUFFIXES = (
    ".example",
    ".test",
    ".invalid",
    ".localhost",
    ".local",
    ".internal",
    ".svc",
    ".cluster.local",
    ".lan",
    ".home",
    ".corp",
)
_PLACEHOLDER_DOMAINS = ("example.com", "example.org", "example.net", "localhost")
_FQDN = re.compile(r"(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")


def clean_host(value: str) -> str | None:
    """A real public hostname, or None for templates, wildcards, IPs and placeholders."""
    v = value.strip().strip("\"'`,;").lower().rstrip(".")
    if not v or any(c in v for c in "{}$<>%*@ /\\=") or v.startswith("-"):
        return None
    v = v.split(":", 1)[0]
    try:
        ipaddress.ip_address(v)
        return None
    except ValueError:
        pass
    if not _FQDN.fullmatch(v):
        return None
    if v.endswith(_PLACEHOLDER_SUFFIXES) or any(
        v == d or v.endswith("." + d) for d in _PLACEHOLDER_DOMAINS
    ):
        return None
    return v


_K8S_KINDS = re.compile(
    r"^\s*kind:\s*(Ingress|Gateway|HTTPRoute|GRPCRoute|VirtualService|Certificate|"
    r"IngressRoute|ManagedCertificate)\b",
    re.M,
)
_YAML_HOST = re.compile(r"^\s*-?\s*(?:host|hostname|domainName|domain):\s*[\"']?([^\s\"'#]+)")
_YAML_LIST_KEY = re.compile(r"^(\s*)-?\s*(hosts|dnsNames|hostnames|domains):\s*(\[.*\])?\s*$")
_YAML_ITEM = re.compile(r"^(\s*)-\s*[\"']?([^\s\"'#]+)[\"']?\s*$")
_TF_HOST = re.compile(r"^\s*(domain_name|domain|hostname|server_name)\s*=\s*\"([^\"]+)\"")
_TF_LIST = re.compile(r"^\s*(domains|subject_alternative_names|aliases)\s*=\s*\[([^\]]*)\]?")
_NGINX_SERVER_NAME = re.compile(r"^\s*server_name\s+([^;]+);")

_AWS_REGION = re.compile(r"\b((?:us|eu|ap|sa|ca|me|af|il|mx)-(?:gov-)?[a-z]+-\d)\b")
_GCP_PROJECT_ARG = re.compile(r"--project(?:=|\s+)[\"']?([a-z][a-z0-9-]{4,28}[a-z0-9])\b")
_TF_GCP_PROJECT = re.compile(r"^\s*project\s*=\s*\"([a-z][a-z0-9-]{4,28}[a-z0-9])\"")


def _yaml_hosts(text: str, rel: str, out: Discovery) -> None:
    helm_values = PurePosixPath(rel).name.lower().startswith("values")
    if not (_K8S_KINDS.search(text) or helm_values or rel.lower().startswith("serverless")):
        return
    list_indent = None
    for n, raw in enumerate(text.splitlines(), 1):
        if list_indent is not None:
            m = _YAML_ITEM.match(raw)
            if m and len(m.group(1)) >= list_indent:
                _add(out, m.group(2), rel, n)
                continue
            if raw.strip():
                list_indent = None
        m = _YAML_LIST_KEY.match(raw)
        if m:
            if m.group(3):  # inline list: hosts: [a.example.org, b.example.org]
                for item in m.group(3).strip("[]").split(","):
                    _add(out, item, rel, n)
            else:
                list_indent = len(m.group(1))
            continue
        m = _YAML_HOST.match(raw)
        if m:
            _add(out, m.group(1), rel, n)


def _add(out: Discovery, value: str, rel: str, line: int) -> None:
    host = clean_host(value)
    if host:
        out.hosts.setdefault(host, f"{rel}:{line}")


def discover_file(rel: str, text: str) -> Discovery:
    """Hostnames and cloud signals in one production file."""
    out = Discovery()
    p = PurePosixPath(rel)
    name = p.name.lower()
    suffix = p.suffix.lower()
    low = rel.lower()

    # --- hostnames
    if suffix in (".yaml", ".yml"):
        _yaml_hosts(text, rel, out)
    elif suffix == ".tf":
        for n, raw in enumerate(text.splitlines(), 1):
            m = _TF_HOST.match(raw)
            if m:
                _add(out, m.group(2), rel, n)
            m = _TF_LIST.match(raw)
            if m:
                for item in re.findall(r"\"([^\"]+)\"", m.group(2)):
                    _add(out, item, rel, n)
    elif name == "cname" and p.parent == PurePosixPath("."):
        first = text.strip().splitlines()[0] if text.strip() else ""
        _add(out, first, rel, 1)
    elif suffix in (".conf", ".nginx", ".vhost") or "nginx" in name:
        for n, raw in enumerate(text.splitlines(), 1):
            m = _NGINX_SERVER_NAME.match(raw)
            if m:
                for item in m.group(1).split():
                    _add(out, item, rel, n)

    # --- AWS
    aws = False
    if suffix == ".tf" and re.search(r'provider\s+"aws"|resource\s+"aws_', text):
        aws = True
        out.aws_regions += [r for r in _AWS_REGION.findall(text) if r not in out.aws_regions]
    elif name in ("cdk.json", "samconfig.toml", "copilot.yml") or low.startswith("copilot/"):
        aws = True
    elif suffix in (".yaml", ".yml", ".json", ".toml") and (
        "AWSTemplateFormatVersion" in text
        or ("serverless" in name and re.search(r"^\s*name:\s*aws\b", text, re.M))
    ):
        aws = True
    elif low.startswith(".github/workflows/") and "aws-actions/configure-aws-credentials" in text:
        aws = True
    if aws:
        out.aws.append(rel)
        if not out.aws_regions:
            for m in re.finditer(
                r"(?:region|aws-region|AWS_REGION|AWS_DEFAULT_REGION)\W+([a-z]{2}-[a-z-]+-\d)", text
            ):
                if m.group(1) not in out.aws_regions:
                    out.aws_regions.append(m.group(1))

    # --- Google Cloud
    gcp = False
    if suffix == ".tf" and re.search(r'provider\s+"google(-beta)?"|resource\s+"google_', text):
        gcp = True
        for raw in text.splitlines():
            m = _TF_GCP_PROJECT.match(raw)
            if m and m.group(1) not in out.gcp_projects:
                out.gcp_projects.append(m.group(1))
    elif name in ("app.yaml", "cloudbuild.yaml", "cloudbuild.yml") and (
        name.startswith("cloudbuild") or re.search(r"^runtime:", text, re.M)
    ):
        gcp = True
    elif name == ".firebaserc":
        gcp = True
        m = re.search(r"\"default\"\s*:\s*\"([a-z][a-z0-9-]{4,28}[a-z0-9])\"", text)
        if m:
            out.gcp_projects.append(m.group(1))
    elif low.startswith(".github/workflows/") and "google-github-actions/" in text:
        gcp = True
        m = re.search(r"project_id:\s*[\"']?([a-z][a-z0-9-]{4,28}[a-z0-9])\b", text)
        if m:
            out.gcp_projects.append(m.group(1))
    if gcp:
        out.gcp.append(rel)
        for m in _GCP_PROJECT_ARG.finditer(text):
            if m.group(1) not in out.gcp_projects:
                out.gcp_projects.append(m.group(1))
    return out

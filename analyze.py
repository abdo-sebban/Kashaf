"""Turn raw findings into short lists worth a manual look. Sends no traffic."""
import re
from urllib.parse import parse_qsl, urlsplit

KEYWORDS = {
    "admin": {"admin", "administrator", "panel", "console", "manage", "cpanel", "backoffice"},
    "non-prod": {"dev", "test", "testing", "stage", "staging", "uat", "qa", "preprod", "sandbox",
                 "demo", "beta", "old", "legacy", "backup"},
    "dev tools": {"jenkins", "gitlab", "git", "jira", "confluence", "grafana", "kibana", "ci",
                  "sonarqube", "nexus", "artifactory", "prometheus", "argocd", "vault"},
    "access": {"vpn", "sso", "auth", "login", "remote", "internal", "intranet"},
    "api": {"api", "graphql", "swagger", "gateway"},
}


def safe(text):
    """Remove control characters: titles and headers are written by the target."""
    return re.sub(r"\s+", " ", re.sub(r"[^\S ]|[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]",
                                     " ", str(text or ""))).strip()


def tags(host, sites, ports):
    words = {re.sub(r"\d+$", "", w) for w in re.split(r"[.-]", host)}
    out = [name for name, keys in KEYWORDS.items() if words & keys]
    if any(s.get("status_code") in (401, 403) for s in sites):
        out.append("restricted")
    if any(re.search(r"\b(log ?in|sign ?in|admin)\b", s.get("title") or "", re.I) for s in sites):
        out.append("login page")
    if any(p not in (80, 443) for p in ports):
        out.append("unusual port")
    return out


def dangling(dns):
    """Names with a CNAME but no address: possible subdomain takeovers, to verify by hand."""
    return {h: r["cname"] for h, r in dns.items() if r["cname"] and not r["ips"]}


def url_lists(urls):
    """Return (URLs with parameters, one per endpoint; parameter names; JavaScript files)."""
    with_params, names, scripts = {}, set(), set()
    for url in sorted(urls):
        try:
            parts = urlsplit(url)
            params = sorted({safe(k) for k, _ in parse_qsl(parts.query, keep_blank_values=True)})
        except ValueError:
            continue
        if parts.path.lower().endswith((".js", ".mjs")):
            scripts.add(url)
        elif params:
            with_params.setdefault((parts.hostname, parts.path, tuple(params)), url)
            names.update(params)
    return set(with_params.values()), names - {""}, scripts

"""Scope rules: the only code that decides whether a host may be touched."""
import ipaddress
import re

_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_PATTERN_LABEL = re.compile(r"^[a-z0-9_*-]{1,63}$")


class ScopeError(ValueError):
    pass


def clean_host(text):
    """Normalise tool output (host, *.host, URL) to a hostname, or None if invalid."""
    h = text.strip().lower()
    h = re.sub(r"^[a-z][a-z0-9+.-]*://", "", h)
    h = re.split(r"[/?#]", h, maxsplit=1)[0].rsplit("@", 1)[-1]
    h = re.sub(r":\d*$", "", h).rstrip(".")
    if h.startswith("*."):
        h = h[2:]
    labels = h.split(".")
    if len(h) > 253 or len(labels) < 2 or not all(_LABEL.match(x) for x in labels):
        return None
    return None if labels[-1].isdigit() else h


class Scope:
    def __init__(self, text):
        self.include, self.exclude = [], []
        for n, line in enumerate(text.splitlines(), 1):
            rule = re.sub(r"(^|\s)#.*", "", line).strip().lower()
            if rule:
                negative = rule.startswith("!")
                pattern = self._parse(rule.lstrip("!").strip(), n)
                (self.exclude if negative else self.include).append(pattern)
        if not self.include:
            raise ScopeError("no in-scope rule found")
        self._inc = [self._regex(p, False) for p in self.include]
        self._exc = [self._regex(p, True) for p in self.exclude]

    @staticmethod
    def _parse(rule, n):
        p = re.sub(r"^https?://", "", rule).rstrip("/")
        try:
            ipaddress.ip_network(p, strict=False)
        except ValueError:
            pass
        else:
            raise ScopeError(f"line {n}: IPs and CIDRs are not supported: {rule}")
        # Dropping a path or port would silently widen the scope, so refuse instead.
        if re.search(r"[/:\s]", p):
            raise ScopeError(f"line {n}: expected a hostname only, got: {rule}")
        labels = p.rstrip(".").split(".")
        if len(labels) < 2 or not all(_PATTERN_LABEL.match(x) for x in labels):
            raise ScopeError(f"line {n}: not a valid domain: {rule}")
        if any("*" in x for x in labels[-2:]):
            raise ScopeError(f"line {n}: wildcard is too broad: {rule}")
        return ".".join(labels)

    @staticmethod
    def _regex(pattern, below):
        body = re.escape(pattern).replace(r"\*", "[a-z0-9_.-]+")
        return re.compile((r"(?:.+\.)?" if below else "") + body)

    def allows(self, host):
        return (any(r.fullmatch(host) for r in self._inc)
                and not any(r.fullmatch(host) for r in self._exc))

    def filter(self, lines):
        hosts = {clean_host(x) for x in lines}
        return {h for h in hosts if h and self.allows(h)}

    @property
    def exact(self):
        return {p for p in self.include if "*" not in p and self.allows(p)}

    @property
    def roots(self):
        """Parent domains to enumerate below, from wildcard rules only."""
        out = set()
        for p in self.include:
            if "*" in p:
                labels = p.split(".")
                last = max(i for i, x in enumerate(labels) if "*" in x)
                out.add(".".join(labels[last + 1:]))
        return out

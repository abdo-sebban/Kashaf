#!/usr/bin/env python3
"""Enumerate the hosts of an authorised scope. Run with -h for usage."""
import argparse
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from analyze import dangling, safe, tags, url_lists
from report import Terminal, render_html
from scope import Scope, ScopeError, clean_host

HERE = Path(__file__).resolve().parent
BIN = Path(os.environ.get("KASHAF_BIN", HERE / "bin"))
RECORDS = ("mx", "ns", "txt", "srv", "caa")
MAX_ROUNDS = 3  # how often hosts found inside responses are themselves probed


def write(path, items):
    path.write_text("".join(f"{x}\n" for x in sorted(items)))
    return path


def jsonl(lines):
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            yield row


def strings(value):
    """Every string inside a JSON value."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, (list, dict)):
        for item in value.values() if isinstance(value, dict) else value:
            yield from strings(item)


def crtsh(domain):
    url = "https://crt.sh/?" + urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})
    req = urllib.request.Request(url, headers={"User-Agent": "kashaf"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                rows = json.load(r)
            return [n for row in rows for n in row.get("name_value", "").splitlines()]
        except (OSError, ValueError):
            if attempt == 2:
                raise
            time.sleep(5 * (attempt + 1))


class Kashaf:
    def __init__(self, args, scope, out, ui):
        self.args, self.scope, self.out, self.ui = args, scope, out, ui
        self.raw = out / "raw"
        self.lock, self.runs, self.warnings = threading.Lock(), 0, []
        self.sources = {}   # host -> names of the steps that found it
        self.dns = {}       # host -> {"ips", "cname", "cdn"}
        self.records = {}   # host -> {record type: values}
        self.ports = {}     # host -> open ports
        self.sites = {}     # url -> httpx row
        self.urls = set()   # historical and crawled URLs

    # -- helpers

    def warn(self, msg):
        with self.lock:
            self.warnings.append(msg)
            self.ui.warn(msg)

    def tool(self, name, *args, stdin=None):
        """Run a tool and return its stdout lines. A failure is recorded, not fatal."""
        with self.lock:
            self.runs += 1
            stamp = f"{self.runs:02d}-{name}"
        stdout, stderr = self.raw / f"{stamp}.out", self.raw / f"{stamp}.err"
        with stdout.open("w") as o, stderr.open("w") as e:
            try:
                code = subprocess.run(
                    [str(BIN / name), *map(str, args)], stdout=o, stderr=e, timeout=self.args.timeout,
                    **({"input": stdin, "text": True} if stdin else {"stdin": subprocess.DEVNULL}),
                ).returncode
                if code:
                    self.warn(f"{name} exited with {code}, see {stderr}")
            except subprocess.TimeoutExpired:
                self.warn(f"{name} stopped after {self.args.timeout}s, partial results kept")
            except OSError as ex:
                self.warn(f"{name} could not start: {ex}")
        return stdout.read_text(errors="replace").splitlines()

    def listing(self, name, items):
        with self.lock:
            self.runs += 1
            return write(self.raw / f"{self.runs:02d}-{name}.txt", items)

    def headers(self):
        return [x for h in self.args.header for x in ("-H", h)]

    def add(self, names, source):
        """Record in-scope names and return the ones not seen before."""
        found = self.scope.filter(names)
        new = found - set(self.sources)
        for h in found:
            self.sources.setdefault(h, set()).add(source)
        return new

    def add_urls(self, urls):
        for url in map(str.strip, urls):
            if url.startswith(("http://", "https://")) and safe(url) == url:
                host = clean_host(url)
                if host and self.scope.allows(host):
                    self.urls.add(url)

    @property
    def live(self):
        return {h for h, r in self.dns.items() if r["ips"]}

    def lookup(self, hosts):
        """Resolve names and return {host: {"ips", "cname", "cdn"}}."""
        if not hosts:
            return {}
        cmd = ["-l", self.listing("to-resolve", hosts), "-a", "-aaaa", "-cname", "-cdn", "-json",
               "-silent", "-duc", "-rl", self.args.dns_rate]
        if self.args.resolvers:
            cmd += ["-r", self.args.resolvers]
        found = {}
        for row in jsonl(self.tool("dnsx", *cmd)):
            host = clean_host(row.get("host", ""))
            ips = sorted(set((row.get("a") or []) + (row.get("aaaa") or [])))
            cname = [safe(c) for c in row.get("cname") or []]
            if host in hosts and (ips or cname):
                found[host] = {"ips": ips, "cname": cname, "cdn": safe(row.get("cdn-name"))}
        return found

    def discover(self, names, source):
        """Add names and resolve the new ones. Returns the new live hosts."""
        found = self.lookup(self.add(names, source))
        self.dns.update(found)
        return {h for h, r in found.items() if r["ips"]}

    # -- steps

    def passive(self):
        self.add(self.scope.exact, "scope file")
        roots = sorted(self.scope.roots)
        history = roots + sorted(h for h in self.scope.exact
                                 if not any(h.endswith("." + r) for r in roots))

        def certificates():
            names = []
            for root in roots:
                try:
                    names += crtsh(root)
                except (OSError, ValueError) as e:
                    self.warn(f"crt.sh failed for {root}: {e}")
            return names

        with ThreadPoolExecutor() as pool:
            archive = pool.submit(self.tool, "gau", "--subs", stdin="\n".join(history) + "\n")
            jobs = {}
            if roots:
                jobs["subfinder"] = pool.submit(self.tool, "subfinder", "-dL",
                                                self.listing("roots", roots), "-all", "-silent", "-duc")
                jobs["crt.sh"] = pool.submit(certificates)
            for source, job in jobs.items():
                self.add(job.result(), source)
            self.add_urls(archive.result())
            self.add(archive.result(), "web archives")

    def dns_records(self):
        cmd = ["-l", self.listing("records", self.live), "-json", "-silent", "-duc", "-axfr",
               "-rl", self.args.dns_rate, *(f"-{r}" for r in RECORDS)]
        if self.args.resolvers:
            cmd += ["-r", self.args.resolvers]
        names = []
        for row in jsonl(self.tool("dnsx", *cmd)):
            host = clean_host(row.get("host", ""))
            if host not in self.sources:
                continue
            found = {r: sorted({safe(v) for v in row.get(r) or []}) for r in RECORDS}
            self.records[host] = {r: v for r, v in found.items() if v}
            names += [w for s in strings({k: row.get(k) for k in (*RECORDS, "axfr")}) for w in s.split()]
        return self.discover(names, "DNS records")

    def certificates(self):
        names = self.tool("tlsx", "-l", self.listing("tls", self.live),
                          "-san", "-cn", "-resp-only", "-silent", "-duc")
        return self.discover(names, "TLS certificates")

    def guess(self):
        """Wordlist and permutation guesses, minus anything under wildcard DNS."""
        words = [w.strip() for w in Path(self.args.wordlist).read_text().splitlines()]
        names = {f"{w}.{r}" for r in self.scope.roots for w in words if w and not w.startswith("#")}
        if self.sources:
            names |= set(self.tool("alterx", "-l", self.listing("seeds", self.sources), "-enrich",
                                   "-silent", "-duc", "-limit", self.args.max_permutations))
        found = self.lookup(self.scope.filter(names) - set(self.sources))
        # With wildcard DNS every guess "exists". Ask for a random name under each parent:
        # if that resolves, guesses below the parent prove nothing.
        probes = {f"{secrets.token_hex(8)}.{p}": p for p in {h.split(".", 1)[1] for h in found}}
        wild = {probes[h] for h in self.lookup({h for h in probes if self.scope.allows(h)})}
        kept = {h: r for h, r in found.items() if h.split(".", 1)[1] not in wild}
        self.add(kept, "guessing")
        self.dns.update(kept)
        return kept, wild

    def scan_ports(self, hosts):
        if not hosts:
            return
        rows = self.tool("naabu", "-list", self.listing("ports", hosts), "-top-ports",
                         self.args.top_ports, "-s", "c", "-ec", "-rate", self.args.port_rate,
                         "-json", "-silent", "-duc")
        for r in jsonl(rows):
            if r.get("host") in hosts and isinstance(r.get("port"), int):
                self.ports.setdefault(r["host"], set()).add(r["port"])

    def probe(self, hosts):
        """Probe hosts over HTTP, then do the same for new hosts named in the responses."""
        for _ in range(MAX_ROUNDS):
            if not hosts:
                return
            if self.args.ports:
                self.scan_ports(hosts)
            targets = set(hosts) | {f"{h}:{p}" for h in hosts for p in self.ports.get(h, ())
                                    if p not in (80, 443)}
            # Redirects are recorded but not followed: they can lead out of scope.
            rows = list(jsonl(self.tool(
                "httpx", "-l", self.listing("http", targets), "-json", "-silent", "-duc", "-sc",
                "-title", "-td", "-server", "-location", "-efqdn", "-rl", self.args.rate,
                *self.headers())))
            names = []
            for r in rows:
                if clean_host(r.get("url", "")) in self.live:
                    self.sites[r["url"]] = r
                    names += (r.get("body_fqdn") or []) + [r.get("location") or ""]
            hosts = self.discover(names, "page content")

    def crawl(self):
        urls = self.tool("katana", "-list", self.listing("crawl", self.sites), "-d", "3", "-jc",
                         "-kf", "all", "-fs", "fqdn", "-dr", "-rl", self.args.rate,
                         "-silent", "-duc", *self.headers())
        before = len(self.urls)
        self.add_urls(urls)
        self.probe(self.discover(urls, "crawling"))
        return len(self.urls) - before

    def run(self):
        a, step = self.args, self.ui.step
        with step("Public sources") as done:
            self.passive()
            done(f"{len(self.sources)} names, {len(self.urls)} URLs")
        if a.passive:
            return
        with step("DNS resolution") as done:
            self.dns.update(self.lookup(set(self.sources)))
            done(f"{len(self.live)} live hosts")
        if a.dns and self.live:
            with step("DNS records") as done:
                done(f"+{len(self.dns_records())} hosts")
        if a.tls and self.live:
            with step("TLS certificates") as done:
                done(f"+{len(self.certificates())} hosts")
        if a.guess and self.scope.roots:
            with step("Guessing names") as done:
                kept, wild = self.guess()
                done(f"+{len(kept)} hosts" + (f", {len(wild)} wildcard zones skipped" if wild else ""))
        if self.live:
            with step("Ports and websites" if a.ports else "Websites") as done:
                self.probe(self.live)
                done(f"{len(self.sites)} sites")
        if a.crawl and self.sites:
            with step("Crawling") as done:
                done(f"+{self.crawl()} URLs")

    # -- results

    def results(self, name, started, before):
        by_host = {}
        for url, row in self.sites.items():
            by_host.setdefault(clean_host(url), []).append(row)
        empty = {"ips": [], "cname": [], "cdn": ""}
        hosts = [{"host": h, **self.dns.get(h, empty), "ports": sorted(self.ports.get(h, ())),
                  "tags": tags(h, by_host.get(h, []), self.ports.get(h, ())) if h in self.live
                  or self.args.passive else [],
                  "sources": sorted(self.sources[h])} for h in sorted(self.sources)]
        sites = [{"url": url, "status": r.get("status_code") or 0, "title": safe(r.get("title")),
                  "tech": [safe(t) for t in r.get("tech") or []], "server": safe(r.get("webserver")),
                  "location": safe(r.get("location"))} for url, r in self.sites.items()]
        sites.sort(key=lambda s: (s["status"], s["url"]))
        new = sorted(self.live - before) if before is not None else []
        counts = {"names found": len(hosts)}
        if not self.args.passive:
            counts.update({"live hosts": len(self.live), "live sites": len(sites)})
            if self.args.ports:
                counts["open ports"] = sum(map(len, self.ports.values()))
            if before is not None:
                counts["new since last run"] = len(new)
        counts["URLs"] = len(self.urls)
        return {"name": name, "started": started, "scope": self.scope.include, "counts": counts,
                "warnings": self.warnings, "new": new, "dangling": dangling(self.dns),
                "sites": sites, "hosts": hosts, "records": self.records}

    def save(self, data):
        with_params, params, scripts = url_lists(self.urls)
        files = {
            "hosts.txt": self.sources, "live-hosts.txt": self.live, "sites.txt": self.sites,
            "ports.txt": {f"{h}:{p}" for h, ps in self.ports.items() for p in ps},
            "ips.txt": {ip for r in self.dns.values() for ip in r["ips"]},
            "new.txt": data["new"], "urls.txt": self.urls, "urls-with-params.txt": with_params,
            "params.txt": params, "js.txt": scripts,
            "dangling-cnames.txt": {f"{h} {' '.join(c)}" for h, c in data["dangling"].items()},
        }
        for name, items in files.items():
            if items:  # no empty files
                write(self.out / name, items)
        (self.out / "report.html").write_text(render_html(data))
        (self.out / "results.json").write_text(json.dumps(data, indent=2) + "\n")


def previous_live(base, current):
    """Live hosts of the latest finished run that resolved names, or None."""
    for d in sorted((d for d in base.iterdir() if d != current), reverse=True):
        try:
            data = json.loads((d / "results.json").read_text())
        except (OSError, ValueError):
            continue
        if data.get("finished") and "live hosts" in data["counts"]:
            return {h["host"] for h in data["hosts"] if h["ips"]}
    return None


def parse_args(argv):
    p = argparse.ArgumentParser(description="Enumerate the hosts of an authorised scope.")
    p.add_argument("scope", type=Path, help="scope file (see scope.example.txt)")
    p.add_argument("-o", "--output", type=Path, default=HERE / "output")
    p.add_argument("-H", "--header", action="append", default=[],
                   help='header added to HTTP requests, e.g. "X-Bug-Bounty: me"')
    g = p.add_argument_group("what to run (default: public sources, DNS, websites)")
    g.add_argument("--passive", action="store_true", help="public sources only, target not contacted")
    g.add_argument("--full", action="store_true", help="everything below")
    g.add_argument("--dns", action="store_true", help="MX/NS/TXT/SRV/CAA records and zone transfer")
    g.add_argument("--tls", action="store_true", help="names in TLS certificates")
    g.add_argument("--guess", action="store_true", help="wordlist and permutation guessing")
    g.add_argument("--ports", action="store_true", help="scan ports and probe websites on them")
    g.add_argument("--crawl", action="store_true", help="crawl live sites, staying on each host")
    g = p.add_argument_group("tuning")
    g.add_argument("-w", "--wordlist", default=HERE / "wordlists" / "small.txt")
    g.add_argument("-r", "--resolvers", help="file of DNS resolvers")
    g.add_argument("--top-ports", choices=("100", "1000", "full"), default="100")
    g.add_argument("--rate", type=int, default=20, help="HTTP requests/s (20)")
    g.add_argument("--dns-rate", type=int, default=100, help="DNS queries/s (100)")
    g.add_argument("--port-rate", type=int, default=100, help="port scan packets/s (100)")
    g.add_argument("--max-permutations", type=int, default=20000)
    g.add_argument("--timeout", type=int, default=3600, help="seconds allowed per tool run (3600)")
    a = p.parse_args(argv)
    if a.full:
        a.dns = a.tls = a.guess = a.ports = a.crawl = True
    if a.passive and (a.dns or a.tls or a.guess or a.ports or a.crawl):
        p.error("--passive cannot be combined with active options")
    if min(a.rate, a.dns_rate, a.port_rate, a.max_permutations, a.timeout) < 1:
        p.error("rates, limits and timeouts must be at least 1")  # 0 means "unlimited" to some tools
    return a


def main(argv=None):
    args = parse_args(argv)
    try:
        scope = Scope(args.scope.read_text())
        if args.guess:
            Path(args.wordlist).read_text()
    except (OSError, ScopeError) as e:
        sys.exit(f"error: {e}")
    needed = ["gau"] + (["subfinder"] if scope.roots else [])
    if not args.passive:
        needed += ["dnsx", "httpx"]
    needed += [t for on, t in ((args.tls, "tlsx"), (args.guess, "alterx"), (args.ports, "naabu"),
                               (args.crawl, "katana")) if on]
    missing = [t for t in needed if not (BIN / t).exists()]
    if missing:
        sys.exit(f"error: missing {', '.join(missing)}. Run: python3 install.py")

    name, now = args.scope.stem, datetime.now()
    out = (args.output / name / now.strftime("%Y%m%d-%H%M%S-%f")).resolve()
    (out / "raw").mkdir(parents=True)
    ui = Terminal()
    ui.header(scope)
    job = Kashaf(args, scope, out, ui)
    finished = False
    try:
        job.run()
        finished = True
    except KeyboardInterrupt:
        job.warn("interrupted, results so far were saved")
    before = None if args.passive else previous_live(out.parent, out)
    data = job.results(name, now.strftime("%Y-%m-%d %H:%M"), before)
    data["finished"] = finished
    job.save(data)
    ui.results(data, out)
    print(out)
    return 1 if job.warnings else 0


if __name__ == "__main__":
    sys.exit(main())

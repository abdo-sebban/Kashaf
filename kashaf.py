#!/usr/bin/env python3
"""Enumerate the hosts of an authorised scope. Run with -h for usage."""
import argparse
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

from scope import Scope, ScopeError, clean_host

HERE = Path(__file__).resolve().parent
BIN = Path(os.environ.get("KASHAF_BIN", HERE / "bin"))


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def write(path, items):
    path.write_text("".join(f"{x}\n" for x in sorted(items)))
    return path


class Runner:
    def __init__(self, out, timeout):
        self.out, self.timeout, self.warnings = out, timeout, []

    def warn(self, msg):
        self.warnings.append(msg)
        log(f"  [!] {msg}")

    def tool(self, name, *args, stdin=None):
        """Run a tool and return its stdout lines. A failure is recorded, not fatal."""
        raw = self.out / "raw"
        stamp = f"{len(list(raw.glob('*.out'))):02d}-{name}"
        stdout, stderr = raw / f"{stamp}.out", raw / f"{stamp}.err"
        with stdout.open("w") as o, stderr.open("w") as e:
            try:
                code = subprocess.run(
                    [str(BIN / name), *map(str, args)], stdout=o, stderr=e, timeout=self.timeout,
                    **({"input": stdin, "text": True} if stdin else {"stdin": subprocess.DEVNULL}),
                ).returncode
                if code:
                    self.warn(f"{name} exited with {code}, see {stderr}")
            except subprocess.TimeoutExpired:
                self.warn(f"{name} stopped after {self.timeout}s, partial results kept")
            except OSError as ex:
                self.warn(f"{name} could not start: {ex}")
        return stdout.read_text(errors="replace").splitlines()


def jsonl(lines):
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            yield row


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


def passive(run, scope):
    roots = sorted(scope.roots)
    if not roots:
        return set()
    listing = write(run.out / "raw" / "roots.txt", roots)
    found = run.tool("subfinder", "-dL", listing, "-all", "-silent", "-duc")
    found += run.tool("gau", "--subs", stdin="\n".join(roots) + "\n")
    for root in roots:
        try:
            found += crtsh(root)
        except (OSError, ValueError) as e:
            run.warn(f"crt.sh failed for {root}: {e}")
    return scope.filter(found)


def resolve(run, hosts, args):
    """Return {host: [ips]} for the names that have an address."""
    if not hosts:
        return {}
    listing = write(run.out / "raw" / "to-resolve.txt", hosts)
    cmd = ["-l", listing, "-a", "-aaaa", "-json", "-silent", "-duc", "-rl", args.dns_rate]
    if args.resolvers:
        cmd += ["-r", args.resolvers]
    live = {}
    for row in jsonl(run.tool("dnsx", *cmd)):
        host = clean_host(row.get("host", ""))
        ips = (row.get("a") or []) + (row.get("aaaa") or [])
        if host in hosts and ips:
            live[host] = sorted(set(ips))
    return live


def guess(run, scope, known, args):
    """Wordlist and permutation guesses, minus anything under wildcard DNS."""
    words = [w.strip() for w in Path(args.wordlist).read_text().splitlines()]
    names = {f"{w}.{r}" for r in scope.roots for w in words if w and not w.startswith("#")}
    if known:
        seeds = write(run.out / "raw" / "seeds.txt", known)
        names |= set(run.tool("alterx", "-l", seeds, "-silent", "-duc",
                              "-limit", args.max_permutations))
    live = resolve(run, scope.filter(names) - known, args)
    # With wildcard DNS every guess "exists". Ask for a random name under each parent:
    # if that resolves, guesses below the parent prove nothing.
    parents = {h.split(".", 1)[1] for h in live}
    probes = {f"{secrets.token_hex(8)}.{p}": p for p in parents}
    allowed = {h for h in probes if scope.allows(h)}
    wild = {probes[h] for h in resolve(run, allowed, args)}
    if wild:
        log(f"  wildcard DNS, guesses dropped under: {', '.join(sorted(wild))}")
    return {h: ips for h, ips in live.items() if h.split(".", 1)[1] not in wild}


def probe(run, live, args):
    listing = write(run.out / "resolved.txt", live)
    cmd = ["-l", listing, "-json", "-silent", "-duc", "-sc", "-title", "-td", "-location",
           "-rl", args.rate]
    for h in args.header:
        cmd += ["-H", h]
    # Redirects are recorded but not followed: they can lead out of scope.
    return [r for r in jsonl(run.tool("httpx", *cmd))
            if r.get("url") and clean_host(r["url"]) in live]


def previous_hosts(base, current):
    runs = [d for d in base.iterdir() if d != current and (d / "summary.json").exists()]
    if not runs:
        return None
    return set((max(runs) / "resolved.txt").read_text().split())


def parse_args(argv):
    p = argparse.ArgumentParser(description="Enumerate the hosts of an authorised scope.")
    p.add_argument("scope", type=Path, help="scope file (see scope.example.txt)")
    p.add_argument("-o", "--output", type=Path, default=HERE / "output")
    p.add_argument("--passive", action="store_true",
                   help="only query public sources; send nothing to the target")
    p.add_argument("--guess", action="store_true", help="add wordlist and permutation guessing")
    p.add_argument("--tls", action="store_true", help="read more names from TLS certificates")
    p.add_argument("--ports", action="store_true", help="scan the top 100 TCP ports")
    p.add_argument("--crawl", action="store_true", help="crawl live sites, staying on each host")
    p.add_argument("--full", action="store_true", help="--guess --tls --ports --crawl")
    p.add_argument("-w", "--wordlist", default=HERE / "wordlists" / "small.txt")
    p.add_argument("-r", "--resolvers", help="file of DNS resolvers")
    p.add_argument("-H", "--header", action="append", default=[],
                   help='header added to HTTP requests, e.g. "X-Bug-Bounty: me"')
    p.add_argument("--rate", type=int, default=20, help="HTTP requests/s and port packets/s")
    p.add_argument("--dns-rate", type=int, default=100, help="DNS queries/s")
    p.add_argument("--max-permutations", type=int, default=20000)
    p.add_argument("--timeout", type=int, default=3600, help="seconds allowed per tool run")
    args = p.parse_args(argv)
    if args.full:
        args.guess = args.tls = args.ports = args.crawl = True
    if args.passive and (args.guess or args.tls or args.ports or args.crawl):
        p.error("--passive cannot be combined with active options")
    if min(args.rate, args.dns_rate, args.max_permutations, args.timeout) < 1:
        p.error("rates, limits and timeouts must be at least 1")  # 0 means "unlimited" to some tools
    return args


def main(argv=None):
    args = parse_args(argv)
    try:
        scope = Scope(args.scope.read_text())
        if args.guess:
            Path(args.wordlist).read_text()
    except (OSError, ScopeError) as e:
        sys.exit(f"error: {e}")
    needed = ["subfinder", "gau"] if scope.roots else []
    if not args.passive:
        needed += ["dnsx", "httpx"]
    needed += [t for on, t in ((args.guess, "alterx"), (args.tls, "tlsx"),
                               (args.ports, "naabu"), (args.crawl, "katana")) if on]
    missing = [t for t in needed if not (BIN / t).exists()]
    if missing:
        sys.exit(f"error: missing {', '.join(missing)}. Run: python3 install.py")

    base = args.output / args.scope.stem
    out = base / datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    (out / "raw").mkdir(parents=True)
    run = Runner(out, args.timeout)
    for rule in scope.include:
        log(f"in scope:     {rule}")
    for rule in scope.exclude:
        log(f"out of scope: {rule}")

    log("[*] passive sources")
    hosts = scope.exact | passive(run, scope)
    summary = {"hosts": len(hosts)}
    if not args.passive:
        log(f"[*] resolving {len(hosts)} names")
        live = resolve(run, hosts, args)
        if args.tls and live:
            log("[*] reading TLS certificates")
            names = run.tool("tlsx", "-l", write(out / "raw" / "tls.txt", live),
                             "-san", "-cn", "-resp-only", "-silent", "-duc")
            extra = scope.filter(names) - hosts
            hosts |= extra
            live.update(resolve(run, extra, args))
        if args.guess:
            log("[*] guessing names")
            guessed = guess(run, scope, hosts, args)
            hosts |= set(guessed)
            live.update(guessed)
        log(f"[*] probing {len(live)} live hosts over HTTP")
        (out / "dns.json").write_text(json.dumps(live, indent=2, sort_keys=True) + "\n")
        sites = probe(run, live, args) if live else []
        write(out / "resolved.txt", live)
        (out / "http.jsonl").write_text("".join(json.dumps(r) + "\n" for r in sites))
        urls = write(out / "urls.txt", {r["url"] for r in sites})
        summary.update(hosts=len(hosts), resolved=len(live), sites=len(sites))
        if args.ports and live:
            log("[*] scanning ports")
            rows = jsonl(run.tool("naabu", "-list", out / "resolved.txt", "-top-ports", "100",
                                  "-s", "c", "-rate", args.rate, "-json", "-silent", "-duc"))
            ports = {f"{r['host']}:{r['port']}" for r in rows if r.get("host") in live and "port" in r}
            write(out / "ports.txt", ports)
            summary["open_ports"] = len(ports)
        if args.crawl and sites:
            log("[*] crawling")
            cmd = ["-list", urls, "-d", "2", "-fs", "fqdn", "-dr", "-rl", args.rate,
                   "-silent", "-duc"]
            for h in args.header:
                cmd += ["-H", h]
            found = {u for u in run.tool("katana", *cmd) if clean_host(u) in live}
            write(out / "crawl.txt", found)
            summary["crawled_urls"] = len(found)
        before = previous_hosts(base, out)
        if before is not None:
            new = set(live) - before
            write(out / "new.txt", new)
            summary["new_since_last_run"] = len(new)
    write(out / "hosts.txt", hosts)
    summary["warnings"] = run.warnings
    # A passive run has no resolved.txt, so it must not become the baseline for new.txt.
    name = "summary-passive.json" if args.passive else "summary.json"
    (out / name).write_text(json.dumps(summary, indent=2) + "\n")
    log("\n" + "\n".join(f"{k}: {v}" for k, v in summary.items() if k != "warnings"))
    if run.warnings:
        log(f"INCOMPLETE: {len(run.warnings)} warning(s) above")
    print(out)
    return 1 if run.warnings else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)

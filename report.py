"""Terminal view and self-contained HTML report."""
import html
import os
import shutil
import sys
import time
from contextlib import contextmanager

from analyze import safe

COLORS = {"dim": 2, "bold": 1, "red": 31, "green": 32, "yellow": 33, "cyan": 36}


class Terminal:
    """Progress and results go to stderr, so stdout stays usable in scripts."""

    def __init__(self):
        self.tty = sys.stderr.isatty()
        self.color = self.tty and not os.environ.get("NO_COLOR")

    def paint(self, text, color):
        return f"\x1b[{COLORS[color]}m{text}\x1b[0m" if self.color else text

    def line(self, text=""):
        print(("\r\x1b[K" if self.tty else "") + text, file=sys.stderr, flush=True)

    def warn(self, text):
        self.line(f"  {self.paint('!', 'yellow')} {text}")

    @contextmanager
    def step(self, title):
        """Show a running step, then replace it with its result."""
        result, start = [], time.monotonic()
        if self.tty:
            print(f"  {self.paint('…', 'cyan')} {title}", end="", file=sys.stderr, flush=True)
        yield result.append
        took = self.paint(f"{time.monotonic() - start:.0f}s", "dim")
        self.line(f"  {self.paint('✓', 'green')} {title:<24} {' '.join(result):<34} {took}")

    def header(self, scope):
        self.line(f"\n{self.paint('KASHAF', 'bold')} {self.paint('scope-aware recon', 'dim')}\n")
        self.line(f"  in scope      {', '.join(scope.include)}")
        if scope.exclude:
            self.line(f"  out of scope  {', '.join(scope.exclude)}")
        self.line()

    def results(self, data, folder, limit=25):
        sites = data["sites"]
        if sites:
            width = shutil.get_terminal_size((110, 24)).columns
            url_w = min(max(len(s["url"]) for s in sites[:limit]), 48)
            rest = max(width - url_w - 12, 20)
            self.line(f"\n{self.paint('LIVE SITES', 'bold')}")
            for s in sites[:limit]:
                code = s["status"]
                color = "green" if code < 300 else "cyan" if code < 400 else "yellow" if code < 500 else "red"
                info = " · ".join(x for x in (s["title"], ", ".join(s["tech"])) if x)
                self.line(f"  {self.paint(str(code), color)}  {cut(s['url'], url_w):<{url_w}}  "
                          f"{cut(info, rest)}")
            if len(sites) > limit:
                self.line(self.paint(f"  … {len(sites) - limit} more in report.html", "dim"))
        notable = [h for h in data["hosts"] if h["tags"]]
        if notable:
            self.line(f"\n{self.paint('WORTH A LOOK', 'bold')}")
            for h in notable[:limit]:
                self.line(f"  {h['host']:<42} {self.paint(', '.join(h['tags']), 'yellow')}")
            if len(notable) > limit:
                self.line(self.paint(f"  … {len(notable) - limit} more in report.html", "dim"))
        if data["dangling"]:
            self.line(f"\n{self.paint('DANGLING CNAMES', 'bold')} (possible takeover, verify by hand)")
            for host, cname in list(data["dangling"].items())[:limit]:
                self.line(f"  {host} → {', '.join(cname)}")
        self.line(f"\n{self.paint('SUMMARY', 'bold')}")
        for name, value in data["counts"].items():
            self.line(f"  {name:<22}{value:>8}")
        if data["warnings"]:
            self.line(self.paint(f"\n  INCOMPLETE: {len(data['warnings'])} step(s) failed, see above",
                                 "yellow"))
        self.line(f"\n  Report: {folder / 'report.html'}\n")


def cut(text, width):
    return text if len(text) <= width else text[:width - 1] + "…"


CSS = """
:root{color-scheme:light dark;--bg:#f7f7f5;--card:#fff;--fg:#1c1e21;--dim:#666c75;--line:#dfe1e4;--acc:#0b6e5a;--warn:#8a5300}
@media(prefers-color-scheme:dark){:root{--bg:#131517;--card:#1b1e21;--fg:#e7e9eb;--dim:#9aa1a9;--line:#30353a;--acc:#4fc3a8;--warn:#e5ad55}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,sans-serif}
main{max-width:1280px;margin:auto;padding:28px 20px}h1{margin:0;font-size:24px}h2{font-size:16px;margin:30px 0 8px}
.dim{color:var(--dim)}.warn,.tag{color:var(--warn)}.stats{display:flex;flex-wrap:wrap;gap:8px 32px;margin:20px 0}
.stats b{display:block;font-size:24px;font-variant-numeric:tabular-nums}
input{width:100%;padding:9px 12px;font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:6px}
.wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:6px}
table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:7px 12px;border-top:1px solid var(--line);overflow-wrap:anywhere;min-width:70px}
tr:first-child th{border-top:0}th{color:var(--dim);font-weight:500}td:first-child{font-variant-numeric:tabular-nums}a{color:var(--acc)}
"""
JS = """
document.getElementById('q').addEventListener('input',e=>{const q=e.target.value.toLowerCase();
document.querySelectorAll('tbody tr').forEach(r=>{r.hidden=!r.textContent.toLowerCase().includes(q)})})
"""


def esc(value):
    return html.escape(safe(value), quote=True)


def table(title, columns, rows):
    if not rows:
        return ""
    head = "".join(f"<th>{esc(c)}</th>" for c in columns)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>\n" for row in rows)
    return (f"<h2>{esc(title)} <span class=dim>{len(rows)}</span></h2><div class=wrap><table>"
            f"<thead><tr>{head}</tr></thead><tbody>\n{body}</tbody></table></div>\n")


def link(url):
    if not url.startswith(("http://", "https://")):
        return esc(url)
    return f'<a href="{esc(url)}" rel="noreferrer noopener" target="_blank">{esc(url)}</a>'


def render_html(data):
    stats = "".join(f"<div><b>{v}</b><span class=dim>{esc(k)}</span></div>"
                    for k, v in data["counts"].items())
    warnings = "".join(f"<p class=warn>Incomplete: {esc(w)}</p>" for w in data["warnings"])
    sites = [(s["status"], link(s["url"]), esc(s["title"]), esc(", ".join(s["tech"])),
              esc(s["server"]), esc(s["location"])) for s in data["sites"]]
    hosts = [(esc(h["host"]), f"<span class=tag>{esc(', '.join(h['tags']))}</span>",
              esc(", ".join(h["ips"])), esc(", ".join(h["cname"])), esc(", ".join(map(str, h["ports"]))),
              esc(h["cdn"]), esc(", ".join(h["sources"])))
             for h in sorted(data["hosts"], key=lambda h: (not h["tags"], h["host"]))]
    records = [(esc(h), esc(t.upper()), esc(v)) for h, r in data["records"].items()
               for t, values in r.items() for v in values]
    return f"""<!doctype html>
<html lang=en><head><meta charset=utf-8><meta name=viewport content="width=device-width">
<meta http-equiv=Content-Security-Policy content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>Kashaf: {esc(data['name'])}</title><style>{CSS}</style></head><body><main>
<h1>{esc(data['name'])}</h1><div class=dim>{esc(data['started'])} · {esc(', '.join(data['scope']))}</div>
<div class=stats>{stats}</div>{warnings}
<input id=q type=search placeholder="Filter every table" aria-label="Filter every table">
{table("New since last run", ["Host"], [(esc(h),) for h in data["new"]])}
{table("Dangling CNAMEs (possible takeover, verify by hand)", ["Host", "Points to"],
       [(esc(h), esc(", ".join(c))) for h, c in data["dangling"].items()])}
{table("Live sites", ["Status", "URL", "Title", "Technologies", "Server", "Redirects to"], sites)}
{table("Hosts", ["Host", "Worth a look", "IPs", "CNAME", "Open ports", "CDN", "Found by"], hosts)}
{table("DNS records", ["Host", "Type", "Value"], records)}
</main><script>{JS}</script></body></html>
"""

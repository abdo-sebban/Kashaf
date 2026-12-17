<p align="center">
  <img src="docs/images/banner.png" alt="Kashaf (كشّاف): find every host in scope, touch nothing outside it" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.8%2B-f0b84a?style=flat-square&labelColor=0e1a1f" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20macOS-f0b84a?style=flat-square&labelColor=0e1a1f" alt="Linux and macOS">
  <img src="https://img.shields.io/badge/pip%20dependencies-none-f0b84a?style=flat-square&labelColor=0e1a1f" alt="No pip dependencies">
</p>

**Kashaf** (كشّاف, Arabic for "scout") maps the attack surface of a bug bounty or pentest scope.
You give it a list of domains. It runs proven recon tools in the right order, drops every
out-of-scope host before probing, and puts the results in one clean report.

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#scope-file">Scope file</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#results">Results</a> ·
  <a href="#good-to-know">Good to know</a>
</p>

> [!WARNING]
> Only use Kashaf on targets you have permission to test, and read the program's rules on
> automated scanning first.

<p align="center">
  <img src="docs/images/terminal.png" alt="Terminal output: steps, live sites, hosts worth a look and a summary" width="820">
  <br><sub>Demo data</sub>
</p>

## Why Kashaf

- **Scope first.** Each discovered host is checked against your rules, and exclusions always win.
- **Steps feed each other.** A host found in a certificate, a page or a script is resolved and probed too.
- **Less noise.** Guesses under wildcard DNS are dropped, and hosts worth a look are flagged.
- **Shows what changed.** Each run lists the live hosts that were not there last time.
- **Easy setup.** One command downloads the tools and verifies their checksums. No root, no Go.

## Quick start

```sh
git clone https://github.com/abdo-sebban/Kashaf.git
cd Kashaf
python3 install.py                  # downloads the tools into ./bin
cp scope.example.txt scope.txt      # then put your domains in it
./kashaf.py scope.txt
```

## How it works

```mermaid
flowchart LR
    A[Scope file] --> B[Public sources]
    B --> C{Scope filter}
    C --> D[DNS]
    D --> E[Certificates<br>and guesses]
    E --> F[Ports and<br>websites]
    F --> G[Crawling]
    G --> H[Report]
    E -. new hosts .-> C
    F -. new hosts .-> C
    G -. new hosts .-> C
```

## Scope file

| Rule | Meaning |
|---|---|
| `*.example.com` | every subdomain, but not `example.com` itself |
| `example.com` | exactly this host |
| `!old.example.com` | out of scope, with everything below it. Always wins |

IPs, CIDRs, ports and paths are rejected.

## Usage

```sh
./kashaf.py scope.txt --passive                     # public sources only
./kashaf.py scope.txt                               # + DNS and websites
./kashaf.py scope.txt --full -H "X-Bug-Bounty: me"  # everything
```

| Option | Adds | Tool |
|---|---|---|
| (always) | subdomains and old URLs from public sources | subfinder, gau, crt.sh |
| (default) | live hosts, websites, titles, technologies, hosts named in pages | dnsx, httpx |
| `--dns` | MX, NS, TXT, SRV, CAA records and a zone transfer attempt | dnsx |
| `--tls` | names found in certificates | tlsx |
| `--guess` | wordlist and permutations, with wildcard DNS filtering | alterx, dnsx |
| `--ports` | open ports, and websites on unusual ports | naabu, httpx |
| `--crawl` | URLs, JavaScript files, robots.txt, sitemaps | katana |

In-scope hosts found by one step are passed on to the steps after it.

Use `--rate` (HTTP, default 20/s), `--dns-rate` (100/s) and `--port-rate` (100/s) to respect
program limits. `--top-ports` takes `100`, `1000` or `full`. The built-in wordlist is small;
pass a bigger one with `-w`. API keys in `~/.config/subfinder/provider-config.yaml` give
subfinder more sources.

## Results

<p align="center">
  <img src="docs/images/report.png" alt="HTML report with live sites, technologies and hosts" width="900">
  <br><sub><code>report.html</code>, demo data</sub>
</p>

The terminal shows live sites, hosts worth a look and a summary. Each run also gets its own
folder, `output/<scope name>/<time>/`. Empty files are not created.

| File | Content |
|---|---|
| `report.html` | everything in one page, with a filter box |
| `results.json` | the same data for scripts |
| `hosts.txt`, `live-hosts.txt` | all names found, and those that resolve |
| `sites.txt`, `ports.txt`, `ips.txt` | websites, open ports, addresses |
| `new.txt` | live hosts that were not in the previous finished run |
| `dangling-cnames.txt` | possible subdomain takeovers, to verify by hand |
| `urls.txt`, `js.txt` | known URLs and JavaScript files |
| `urls-with-params.txt`, `params.txt` | one URL per endpoint with parameters, and parameter names |
| `raw/` | unfiltered tool output, **which can contain out-of-scope names** |

The exit code is 1 if any source or tool failed, so incomplete runs are visible.

## Good to know

- Public sources receive your root domains.
- `--dns` attempts a zone transfer, which contacts the domain's name servers. A third party may run them.
- An in-scope name can point to a third-party service. Check the CNAME column in the report before testing it.
- Kashaf finds and maps targets. It does not scan for vulnerabilities.
- Scope files and results are in `.gitignore`, so they are not committed by accident.

## Tests

```sh
python3 -m unittest discover -s tests   # offline, uses stand-in tools
```

## Credits

Kashaf runs [subfinder](https://github.com/projectdiscovery/subfinder),
[dnsx](https://github.com/projectdiscovery/dnsx),
[httpx](https://github.com/projectdiscovery/httpx),
[tlsx](https://github.com/projectdiscovery/tlsx),
[alterx](https://github.com/projectdiscovery/alterx),
[naabu](https://github.com/projectdiscovery/naabu) and
[katana](https://github.com/projectdiscovery/katana) by ProjectDiscovery,
[gau](https://github.com/lc/gau) by lc, and searches [crt.sh](https://crt.sh).

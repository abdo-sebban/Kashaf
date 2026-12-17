# Kashaf (كشّاف)

Arabic for "scout". Enumerates the hosts of an authorised scope (bug bounty, pentest) and checks every
host against your scope rules before any tool contacts it.

**Only use it on targets you have permission to test**, and read the program's rules on
automated scanning first.

## Setup

Linux or macOS, Python 3.8+. No root or Go needed.

```sh
python3 install.py                  # downloads the tools into ./bin
cp scope.example.txt scope.txt      # then edit it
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

- Passive sources receive your root domains.
- An in-scope name can point to a third-party service. Check the CNAME column in the report before testing it.
- Scope files and results are in `.gitignore`.

Tests (offline): `python3 -m unittest discover -s tests`

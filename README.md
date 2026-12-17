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
./kashaf.py scope.txt                               # + DNS and HTTP checks
./kashaf.py scope.txt --full -H "X-Bug-Bounty: me"  # everything
```

| Option | Adds | Tool |
|---|---|---|
| (always) | public sources | subfinder, gau, crt.sh |
| (default) | DNS resolution, HTTP status, title, technologies | dnsx, httpx |
| `--tls` | names found in certificates | tlsx |
| `--guess` | wordlist and permutations, with wildcard DNS filtering | alterx, dnsx |
| `--ports` | top 100 TCP ports | naabu |
| `--crawl` | URLs on live sites, depth 2 | katana |

Use `--rate` (default 20/s) and `--dns-rate` (default 100/s) to respect program limits.
The built-in wordlist is small; pass a bigger one with `-w`.
API keys in `~/.config/subfinder/provider-config.yaml` give subfinder many more results.

## Results

Each run gets its own folder, `output/<scope name>/<time>/`:

- `hosts.txt`: all in-scope names found
- `resolved.txt`, `dns.json`: names that resolve, and their IPs
- `urls.txt`, `http.jsonl`: live sites and details
- `ports.txt`, `crawl.txt`: with `--ports` and `--crawl`
- `new.txt`: hosts that were not in the previous active run
- `summary.json`: counts and warnings (`summary-passive.json` for passive runs)
- `raw/`: unfiltered tool output, **which can contain out-of-scope names**

The exit code is 1 if any source or tool failed, so incomplete runs are visible.

## Good to know

- Passive sources receive your root domains.
- An in-scope name can point to a third-party service. Check `dns.json` before testing it.
- Scope files and results are in `.gitignore`.

Tests (offline): `python3 -m unittest discover -s tests`

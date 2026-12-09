# Web-Recon-tool

Web application penetration testing framework that automates the full recon-to-vuln-assessment pipeline.

## Requirements

- [Subfinder](https://github.com/projectdiscovery/subfinder) — subdomain enumeration
- [httpx](https://github.com/projectdiscovery/httpx) — live host verification
- [Gobuster](https://github.com/OJ/gobuster) — endpoint fuzzing
- [Nuclei](https://github.com/projectdiscovery/nuclei) — vulnerability scanning
- [gau](https://github.com/lc/gau) — historical URL enumeration
- curl, dig, jq, bc

## Install

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/OJ/gobuster/v3@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
sudo apt-get install curl dig jq bc
```

## Usage

```bash
# Basic scan
./web_recon.sh -t https://example.com

# Active scan with all live hosts fuzzed
./web_recon.sh -t https://example.com -a

# Stealth mode
./web_recon.sh -t https://example.com -s

# Custom wordlist and nuclei tags
./web_recon.sh -t https://example.com --wordlist /path/to/wordlist.txt --nuclei-tags cve,sqli

# Skip fuzzing
./web_recon.sh -t https://example.com --fuzz-skip

# Fuzz specific hosts only
./web_recon.sh -t https://example.com --fuzz-select "api,admin"
```

Run `./web_recon.sh -h` for full options.
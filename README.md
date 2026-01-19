# Web Penetration Testing Tool

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-6.2-green.svg)](CHANGELOG.md)
[![Platform](https://img.shields.io/badge/platform-linux-lightgrey.svg)](https://www.linux.org/)
[![Shell](https://img.shields.io/badge/shell-bash-blue.svg)](https://www.gnu.org/software/bash/)

A comprehensive web application security testing framework powered by industry-standard tools including Nuclei, Subfinder, httpx, and Gobuster.
```
    ╔══════════════════════════════════════════════════════════════╗
    ║                                                              ║
    ║      Web Penetration Recon Tool ║ mor3cod3
    ║                                                              ║
    ╚══════════════════════════════════════════════════════════════╝
```



##  Requirements

### Required Tools
```bash
# Core scanning tools (MANDATORY)
- nuclei v3+           # Vulnerability scanning engine
- subfinder            # Subdomain enumeration
- httpx                # HTTP toolkit for probing
- gobuster             # Directory/file brute-forcing

# System utilities
- curl                 # HTTP requests
- dig                  # DNS queries
- timeout              # Scan duration control (GNU coreutils)
```

### Installation

#### Kali Linux / Debian-based Systems
```bash
# Install all required tools
sudo apt-get update
sudo apt-get install -y nuclei subfinder httpx-toolkit gobuster \
                        curl dnsutils coreutils seclists

# Clone the repository
git clone https://github.com/yourusername/web-pentest-tool.git
cd web-pentest-tool

# Make executable
chmod +x pentest.sh

# Verify installation
./pentest.sh --help
```

#### Using Go (Alternative Method)
```bash
# Install Go-based tools
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/OJ/gobuster/v3@latest

# Install SecLists
git clone https://github.com/danielmiessler/SecLists.git /usr/share/seclists
```

## Quick Start

### Basic Usage
```bash
# Simple scan of a target
./pentest.sh -t https://example.com

# Full active scan with verbose output
./pentest.sh -t https://example.com -a -v

# Passive reconnaissance only (non-intrusive)
./pentest.sh -t https://example.com -p
```

### Common Scenarios
```bash
# Bug Bounty Hunting
./pentest.sh -t https://bugcrowd-target.com \
  -a -v \
  --nuclei-tags cve,xss,sqli,rce \
  --nuclei-severity critical,high,medium

# Corporate Security Assessment (Stealth)
./pentest.sh -t https://corporate-site.com \
  -s \
  --wordlist /usr/share/seclists/Discovery/Web-Content/raft-large-words.txt \
  -T 15

# Authenticated Testing
./pentest.sh -t https://app.example.com \
  -c "session=abc123; token=xyz789" \
  --auth "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."

# High-Priority Vulnerabilities Only
./pentest.sh -t https://example.com \
  --nuclei-severity critical,high \
  --nuclei-timeout 3600
```

## 📖 Command-Line Reference

### Required Arguments

| Option | Description |
|--------|-------------|
| `-t, --target <url>` | Target URL or domain (required) |

### Scan Modes

| Option | Description |
|--------|-------------|
| `-p, --passive` | Passive reconnaissance only (subdomain enum, DNS, WHOIS) |
| `-a, --active` | Enable active scanning (intrusive) |
| `-s, --stealth` | Stealth mode with rate limiting (slower, harder to detect) |

### Nuclei Configuration

| Option | Description | Default |
|--------|-------------|---------|
| `--nuclei-severity <list>` | Comma-separated severity levels | `critical,high,medium,low,info` |
| `--nuclei-templates <path>` | Custom Nuclei templates directory | System default |
| `--nuclei-tags <tags>` | Specific Nuclei tags to run | All tags |
| `--nuclei-timeout <sec>` | Maximum scan duration per Nuclei run | `1800` (30 min) |
| `--update-nuclei` | Update Nuclei templates before scanning | Disabled |

### Fuzzing Configuration

| Option | Description | Default |
|--------|-------------|---------|
| `--wordlist <path>` | Custom SecLists wordlist path | Auto-detect |
| `--fuzz-extensions <list>` | File extensions to check | `php,asp,aspx,jsp,html,js` |

### Authentication

| Option | Description |
|--------|-------------|
| `-c, --cookie <cookie>` | Session cookie for authenticated testing |
| `--auth <header>` | Custom Authorization header (e.g., Bearer token) |

### Performance Tuning

| Option | Description | Default |
|--------|-------------|---------|
| `-T, --threads <num>` | Number of concurrent threads | `10` |
| `--timeout <sec>` | HTTP request timeout | `10` |
| `--delay <ms>` | Delay between requests | `0` |
| `--rate-limit <num>` | Requests per second limit | Unlimited |

### Output Options

| Option | Description |
|--------|-------------|
| `-o, --output <dir>` | Custom output directory |
| `-v, --verbose` | Enable verbose output |
| `--user-agent <string>` | Custom User-Agent header |

### Help

| Option | Description |
|--------|-------------|
| `-h, --help` | Display help information |



## Usage Examples

### 1. Quick Vulnerability Scan
```bash
./pentest.sh -t https://example.com
```

### 2. Comprehensive Active Assessment
```bash
./pentest.sh -t https://example.com -a -v -T 20
```


### 3. Stealth Reconnaissance
```bash
./pentest.sh -t https://example.com -s \
  --wordlist /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt
```


## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Credits & Acknowledgments

Built with industry-standard open-source security tools:

- **[Nuclei](https://github.com/projectdiscovery/nuclei)** by ProjectDiscovery - Vulnerability scanning engine
- **[Subfinder](https://github.com/projectdiscovery/subfinder)** by ProjectDiscovery - Subdomain discovery
- **[httpx](https://github.com/projectdiscovery/httpx)** by ProjectDiscovery - HTTP toolkit
- **[Gobuster](https://github.com/OJ/gobuster)** by OJ Reeves - Directory/file brute-forcing
- **[SecLists](https://github.com/danielmiessler/SecLists)** by Daniel Miessler - Security testing wordlists

Special thanks to the information security community for continuous tool development and knowledge sharing.

## 📞 Support & Contact

- **Issues**: [GitHub Issues](https://github.com/sheamm1/web-pentest-tool/issues)
- **Discussions**: [GitHub Discussions](https://github.com/sheamm1/web-pentest-tool/discussions)
- **Author**: mor3cod3
- **Version**: 1.0
- **Last Updated**: January 2026


---

**Remember**: With great power comes great responsibility. Use ethically and legally! 

#!/bin/bash

set -eo pipefail

# Color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
WHITE='\033[1;37m'
NC='\033[0m'

# Global variables
TARGET=""
OUTPUT_DIR=""
PASSIVE_ONLY=false
ACTIVE_SCAN=false
VERBOSE=false
STEALTH_MODE=false
EXPLOIT_MODE=false
THREADS=10
TIMEOUT=10
USER_AGENT="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
DOMAIN=""
RATE_LIMIT=false
DELAY=0
MAX_REDIRECTS=5
COOKIE=""
AUTH_HEADER=""
NUCLEI_SEVERITY="critical,high,medium,low,info"
NUCLEI_TEMPLATES=""
NUCLEI_SCAN_TIMEOUT=1800  # 30 minutes max per Nuclei scan

# Vulnerability counters
VULN_CRITICAL=0
VULN_HIGH=0
VULN_MEDIUM=0
VULN_LOW=0
VULN_INFO=0

# Subdomain takeover counter
TAKEOVER_FOUND=0

# Logging functions
log_with_timestamp() {
    local level="$1"
    local message="$2"
    local timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    echo -e "${level} [${timestamp}] ${message}" | tee -a "$OUTPUT_DIR/scan.log" 2>/dev/null || echo -e "${level} [${timestamp}] ${message}"
}

log_info() { log_with_timestamp "${BLUE}[INFO]${NC}" "$1"; }
log_success() { log_with_timestamp "${GREEN}[SUCCESS]${NC}" "$1"; }
log_warning() { log_with_timestamp "${YELLOW}[WARNING]${NC}" "$1"; }
log_error() { log_with_timestamp "${RED}[ERROR]${NC}" "$1"; }
log_critical() { log_with_timestamp "${RED}[CRITICAL]${NC}" "$1"; ((VULN_CRITICAL++)); }
log_vuln_high() { log_with_timestamp "${RED}[HIGH]${NC}" "$1"; ((VULN_HIGH++)); }
log_vuln_medium() { log_with_timestamp "${YELLOW}[MEDIUM]${NC}" "$1"; ((VULN_MEDIUM++)); }
log_vuln_low() { log_with_timestamp "${CYAN}[LOW]${NC}" "$1"; ((VULN_LOW++)); }
log_vuln_info() { log_with_timestamp "${BLUE}[INFO]${NC}" "$1"; ((VULN_INFO++)); }

# Banner
print_banner() {
    echo -e "${PURPLE}"
    cat << "EOF"
    ╔══════════════════════════════════════════════════════════════╗
    ║                                                              ║
    ║     Web Penetration Recon Tool ║ mor3cod3 ║
    ║                                                              ║
    ╚══════════════════════════════════════════════════════════════╝
EOF
    echo -e "${NC}"
}

# Usage
usage() {
    cat << EOF
${WHITE}Usage:${NC} $0 -t <target> [options]

${WHITE}Required:${NC}
  -t, --target <url>        Target URL (required)

${WHITE}Scan Modes:${NC}
  -p, --passive             Passive reconnaissance only
  -a, --active              Enable active scanning (intrusive)
  -s, --stealth             Stealth mode (slower, harder to detect)

${WHITE}Nuclei Options:${NC}
  --nuclei-severity <list>  Severity levels to scan (default: critical,high,medium,low,info)
  --nuclei-templates <path> Custom Nuclei templates directory
  --nuclei-tags <tags>      Specific Nuclei tags to run (e.g., cve,owasp,xss)
  --nuclei-timeout <sec>    Max time for Nuclei scan (default: 1800 seconds)
  --update-nuclei           Update Nuclei templates before scanning

${WHITE}Fuzzing Options:${NC}
  --wordlist <path>         Custom SecLists wordlist (auto-detect if not specified)
  --fuzz-extensions <list>  File extensions to check (default: php,asp,aspx,jsp,html,js)

${WHITE}Authentication:${NC}
  -c, --cookie <cookie>     Session cookie for authenticated testing
  --auth <header>           Custom authorization header

${WHITE}Performance:${NC}
  -T, --threads <num>       Number of threads (default: 10, max: 50)
  --timeout <sec>           Request timeout (default: 10)
  --delay <ms>              Delay between requests (default: 0)
  --rate-limit <num>        Rate limit (requests per second)

${WHITE}Output:${NC}
  -o, --output <dir>        Output directory
  -v, --verbose             Verbose output

${WHITE}Miscellaneous:${NC}
  -h, --help                Show this help
  --user-agent <string>     Custom user agent

${WHITE}Examples:${NC}
  # Basic scan with optimized tools
  $0 -t https://example.com

  # Full active scan with subdomain enumeration
  $0 -t https://example.com -a -v

  # Stealth scan with custom wordlist
  $0 -t https://example.com -s --wordlist /usr/share/seclists/Discovery/Web-Content/raft-large-words.txt

  # Authenticated scan with specific Nuclei tags
  $0 -t https://example.com -c "session=abc123" --nuclei-tags cve,sqli,xss

  # High-priority vulnerabilities only with custom timeout
  $0 -t https://example.com --nuclei-severity critical,high --nuclei-timeout 3600

${YELLOW}WARNING:${NC} Only test systems you have permission to test!

${CYAN}Tool Stack:${NC}
  - Subfinder: Subdomain enumeration (passive sources)
  - httpx: Live host verification with tech detection
  - Gobuster: Endpoint/directory fuzzing with SecLists
  - Nuclei: Comprehensive vulnerability assessment

EOF
}

# Parse arguments
parse_args() {
    local NUCLEI_TAGS=""
    local UPDATE_NUCLEI=false
    local CUSTOM_WORDLIST=""
    local FUZZ_EXTENSIONS="php,asp,aspx,jsp,html,js"
    
    while [[ $# -gt 0 ]]; do
        case $1 in
            -t|--target) TARGET="$2"; shift 2 ;;
            -o|--output) OUTPUT_DIR="$2"; shift 2 ;;
            -p|--passive) PASSIVE_ONLY=true; shift ;;
            -a|--active) ACTIVE_SCAN=true; shift ;;
            -s|--stealth) STEALTH_MODE=true; DELAY=500; RATE_LIMIT=true; shift ;;
            -v|--verbose) VERBOSE=true; shift ;;
            -c|--cookie) COOKIE="$2"; shift 2 ;;
            --auth) AUTH_HEADER="$2"; shift 2 ;;
            -T|--threads) THREADS="$2"; shift 2 ;;
            --timeout) TIMEOUT="$2"; shift 2 ;;
            --delay) DELAY="$2"; shift 2 ;;
            --rate-limit) RATE_LIMIT="${2:-true}"; shift; [[ "$RATE_LIMIT" =~ ^[0-9]+$ ]] && shift || RATE_LIMIT=true ;;
            --user-agent) USER_AGENT="$2"; shift 2 ;;
            --nuclei-severity) NUCLEI_SEVERITY="$2"; shift 2 ;;
            --nuclei-templates) NUCLEI_TEMPLATES="$2"; shift 2 ;;
            --nuclei-tags) NUCLEI_TAGS="$2"; shift 2 ;;
            --nuclei-timeout) NUCLEI_SCAN_TIMEOUT="$2"; shift 2 ;;
            --update-nuclei) UPDATE_NUCLEI=true; shift ;;
            --wordlist) CUSTOM_WORDLIST="$2"; shift 2 ;;
            --fuzz-extensions) FUZZ_EXTENSIONS="$2"; shift 2 ;;
            -h|--help) usage; exit 0 ;;
            *) log_error "Unknown option: $1"; usage; exit 1 ;;
        esac
    done

    if [[ -z "$TARGET" ]]; then
        log_error "Target URL is required"
        usage
        exit 1
    fi
    
    # Export for use in functions
    export NUCLEI_TAGS
    export UPDATE_NUCLEI
    export CUSTOM_WORDLIST
    export FUZZ_EXTENSIONS
}

# Validate target
validate_target() {
    if [[ ! "$TARGET" =~ ^https?:// ]]; then
        TARGET="https://$TARGET"
        log_info "Added https:// protocol to target"
    fi
    
    DOMAIN=$(echo "$TARGET" | sed -E 's|^https?://||' | sed -E 's|/.*$||' | sed -E 's|:.*$||')
    
    if [[ -z "$DOMAIN" ]]; then
        log_error "Could not extract domain from target URL"
        exit 1
    fi
    
    log_info "Target: $TARGET"
    log_info "Domain: $DOMAIN"
}

# Setup
setup() {
    validate_target
    
    if [[ -z "$OUTPUT_DIR" ]]; then
        OUTPUT_DIR="./pentest_${DOMAIN}_$(date +%Y%m%d_%H%M%S)"
    fi
    
    mkdir -p "$OUTPUT_DIR"/{vulnerabilities,reconnaissance,exploits,reports,evidence,payloads,takeover}
    
    log_info "Output Directory: $OUTPUT_DIR"
    
    if [[ $STEALTH_MODE == true ]]; then
        log_warning "Stealth mode enabled - scan will be slower"
    fi
    
    check_dependencies
    update_nuclei_templates
    
    # Show tool info
    echo ""
    show_tool_info
    echo ""
    
    echo "Scan initiated at $(date)" > "$OUTPUT_DIR/scan.log"
    echo "Target: $TARGET" >> "$OUTPUT_DIR/scan.log"
    echo "Configuration: Threads=$THREADS, Timeout=$TIMEOUT, Stealth=$STEALTH_MODE" >> "$OUTPUT_DIR/scan.log"
    echo "Nuclei Severity: $NUCLEI_SEVERITY" >> "$OUTPUT_DIR/scan.log"
    echo "Nuclei Timeout: $NUCLEI_SCAN_TIMEOUT seconds" >> "$OUTPUT_DIR/scan.log"
    [[ -n "$NUCLEI_TAGS" ]] && echo "Nuclei Tags: $NUCLEI_TAGS" >> "$OUTPUT_DIR/scan.log"
    echo "" >> "$OUTPUT_DIR/scan.log"
}

# Check dependencies
check_dependencies() {
    log_info "Checking dependencies..."
    
    # Required tools
    local required=("curl" "dig" "nuclei" "subfinder" "httpx" "gobuster")
    local missing_required=()
    
    for tool in "${required[@]}"; do
        if ! command -v "$tool" &>/dev/null; then
            missing_required+=("$tool")
        fi
    done
    
    if [[ ${#missing_required[@]} -gt 0 ]]; then
        log_error "Missing required tools: ${missing_required[*]}"
        echo ""
        echo -e "${RED}Installation Instructions:${NC}"
        echo ""
        
        for tool in "${missing_required[@]}"; do
            case $tool in
                nuclei)
                    echo -e "${YELLOW}Nuclei:${NC}"
                    echo "  go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
                    echo "  OR: sudo apt-get install nuclei"
                    ;;
                subfinder)
                    echo -e "${YELLOW}Subfinder:${NC}"
                    echo "  go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
                    echo "  OR: sudo apt-get install subfinder"
                    ;;
                httpx)
                    echo -e "${YELLOW}httpx:${NC}"
                    echo "  go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest"
                    echo "  OR: sudo apt-get install httpx"
                    ;;
                gobuster)
                    echo -e "${YELLOW}Gobuster:${NC}"
                    echo "  go install github.com/OJ/gobuster/v3@latest"
                    echo "  OR: sudo apt-get install gobuster"
                    ;;
                *)
                    echo -e "${YELLOW}$tool:${NC}"
                    echo "  sudo apt-get install $tool"
                    ;;
            esac
            echo ""
        done
        
        exit 1
    fi
    
    # Check for timeout command (GNU coreutils)
    if ! command -v timeout &>/dev/null; then
        log_warning "timeout command not found - Nuclei scans will not have hard timeout limits"
        log_info "Install coreutils: sudo apt-get install coreutils"
    fi
    
    # Display versions
    local nuclei_version=$(nuclei -version 2>/dev/null | head -1 || echo "unknown")
    local subfinder_version=$(subfinder -version 2>/dev/null | head -1 || echo "unknown")
    local httpx_version=$(httpx -version 2>/dev/null | head -1 || echo "unknown")
    local gobuster_version=$(gobuster version 2>/dev/null | head -1 || echo "unknown")
    
    log_success "Nuclei: $nuclei_version"
    log_success "Subfinder: $subfinder_version"
    log_success "httpx: $httpx_version"
    log_success "Gobuster: $gobuster_version"
    
    log_success "All required dependencies present"
}

# Update Nuclei templates
update_nuclei_templates() {
    if [[ "${UPDATE_NUCLEI}" == "true" ]]; then
        log_info "Updating Nuclei templates..."
        nuclei -update-templates -silent 2>&1 | tee -a "$OUTPUT_DIR/scan.log"
        log_success "Nuclei templates updated"
    fi
}

# Show tool information
show_tool_info() {
    echo -e "${CYAN}╔═══════════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║              OPTIMIZED TOOL STACK                         ║${NC}"
    echo -e "${CYAN}╚═══════════════════════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "${WHITE}Subdomain Enumeration:${NC} Subfinder (passive sources)"
    echo -e "${WHITE}Live Host Verification:${NC} httpx (with tech detection)"
    echo -e "${WHITE}Endpoint Fuzzing:${NC} Gobuster (SecLists wordlists)"
    echo -e "${WHITE}Vulnerability Assessment:${NC} Nuclei (6000+ templates)"
    echo -e "${WHITE}Subdomain Takeover:${NC} Nuclei + Custom checks"
    echo -e "${WHITE}Max Scan Duration:${NC} $NUCLEI_SCAN_TIMEOUT seconds per Nuclei scan"
    echo ""
}

# Rate limiting
apply_rate_limit() {
    if [[ $RATE_LIMIT == true ]]; then
        sleep 0.1
    fi
    
    if [[ $DELAY -gt 0 ]]; then
        sleep "$(echo "scale=3; $DELAY/1000" | bc 2>/dev/null || echo "0.001")"
    fi
}

################################################################################
# RECONNAISSANCE - SUBFINDER ONLY
################################################################################

# Subdomain enumeration using Subfinder ONLY
enumerate_subdomains_subfinder() {
    log_info "Subdomain enumeration with Subfinder..."
    echo ""
    
    local subfinder_output="$OUTPUT_DIR/reconnaissance/subfinder_results.txt"
    
    echo -e "${CYAN}╔═══════════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║           SUBFINDER - Subdomain Enumeration               ║${NC}"
    echo -e "${CYAN}╚═══════════════════════════════════════════════════════════╝${NC}"
    echo ""
    
    # Run Subfinder with optimal settings
    local subfinder_cmd=(
        subfinder
        -d "$DOMAIN"
        -all
        -recursive
        -o "$subfinder_output"
    )
    
    if [[ $VERBOSE == true ]]; then
        subfinder_cmd+=(-v)
    else
        subfinder_cmd+=(-silent)
    fi
    
    # Add rate limiting if in stealth mode
    if [[ $STEALTH_MODE == true ]]; then
        subfinder_cmd+=(-rate-limit 10)
        log_info "Stealth mode: Rate limited to 10 req/s"
    fi
    
    log_info "Running Subfinder (this may take a few minutes)..."
    
    if "${subfinder_cmd[@]}" 2>&1 | tee -a "$OUTPUT_DIR/scan.log"; then
        local subdomain_count=$(wc -l < "$subfinder_output" 2>/dev/null || echo 0)
        
        echo ""
        if [[ $subdomain_count -gt 0 ]]; then
            log_success "Subfinder discovered $subdomain_count subdomains"
            echo ""
            echo -e "${GREEN}Top 20 Discovered Subdomains:${NC}"
            echo ""
            head -20 "$subfinder_output" | while IFS= read -r subdomain; do
                echo -e "  ${GREEN}[+]${NC} $subdomain"
            done
            
            if [[ $subdomain_count -gt 20 ]]; then
                echo ""
                echo -e "  ${YELLOW}[*] Additional $((subdomain_count - 20)) subdomains discovered${NC}"
                echo -e "  ${BLUE}[*] Full list: $subfinder_output${NC}"
            fi
        else
            log_warning "No subdomains discovered by Subfinder"
        fi
    else
        log_error "Subfinder failed"
        return 1
    fi
    
    echo ""
}

################################################################################
# LIVE HOST VERIFICATION - HTTPX ONLY
################################################################################

# Verify live hosts using httpx ONLY
verify_live_hosts_httpx() {
    log_info "Verifying live hosts with httpx..."
    echo ""
    
    local subfinder_output="$OUTPUT_DIR/reconnaissance/subfinder_results.txt"
    local httpx_output="$OUTPUT_DIR/reconnaissance/httpx_live_hosts.txt"
    local httpx_json="$OUTPUT_DIR/reconnaissance/httpx_results.json"
    
    if [[ ! -f "$subfinder_output" ]] || [[ $(wc -l < "$subfinder_output" 2>/dev/null || echo 0) -eq 0 ]]; then
        log_warning "No subdomains found for httpx verification"
        return 1
    fi
    
    echo -e "${CYAN}╔═══════════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║              HTTPX - Live Host Verification               ║${NC}"
    echo -e "${CYAN}╚═══════════════════════════════════════════════════════════╝${NC}"
    echo ""
    
    local subdomain_count=$(wc -l < "$subfinder_output")
    log_info "Probing $subdomain_count subdomains..."
    
    # Run httpx with comprehensive checks
    local httpx_cmd=(
        httpx
        -l "$subfinder_output"
        -silent
        -status-code
        -title
        -tech-detect
        -web-server
        -content-length
        -follow-redirects
        -random-agent
        -timeout "$TIMEOUT"
        -threads "$THREADS"
        -json
        -o "$httpx_json"
    )
    
    # Add rate limiting if in stealth mode
    if [[ $STEALTH_MODE == true ]]; then
        httpx_cmd+=(-rate-limit 10)
    fi
    
    if "${httpx_cmd[@]}" 2>&1 | tee -a "$OUTPUT_DIR/scan.log"; then
        # Extract just the URLs to a simpler file
        if [[ -f "$httpx_json" ]]; then
            jq -r '.url' "$httpx_json" 2>/dev/null | sort -u > "$httpx_output" || \
                grep -oP '"url":"https?://[^"]+' "$httpx_json" | sed 's/"url":"//g' | sort -u > "$httpx_output"
        fi
        
        local live_count=$(wc -l < "$httpx_output" 2>/dev/null || echo 0)
        
        echo ""
        if [[ $live_count -gt 0 ]]; then
            log_success "Found $live_count live HTTP/HTTPS hosts"
            echo ""
            echo -e "${GREEN}Live Hosts (Top 15):${NC}"
            echo ""
            
            # Display with details from JSON
            head -15 "$httpx_output" | while IFS= read -r host; do
                if [[ -f "$httpx_json" ]]; then
                    local details=$(jq -r "select(.url==\"$host\") | \"[\(.status_code)] \(.title // \"No Title\") - \(.webserver // \"Unknown\")\"" "$httpx_json" 2>/dev/null || echo "")
                    if [[ -n "$details" ]]; then
                        echo -e "  ${GREEN}[+]${NC} $host"
                        echo -e "      ${CYAN}$details${NC}"
                    else
                        echo -e "  ${GREEN}[+]${NC} $host"
                    fi
                else
                    echo -e "  ${GREEN}[+]${NC} $host"
                fi
            done
            
            if [[ $live_count -gt 15 ]]; then
                echo ""
                echo -e "  ${YELLOW}[*] Additional $((live_count - 15)) live hosts discovered${NC}"
                echo -e "  ${BLUE}[*] Full list: $httpx_output${NC}"
                echo -e "  ${BLUE}[*] Detailed JSON: $httpx_json${NC}"
            fi
        else
            log_warning "No live hosts found"
        fi
    else
        log_error "httpx verification failed"
        return 1
    fi
    
    echo ""
}

################################################################################
# SUBDOMAIN TAKEOVER DETECTION
################################################################################

# Check for subdomain takeover vulnerabilities
check_subdomain_takeover() {
    log_info "Checking for subdomain takeover vulnerabilities..."
    echo ""
    
    local httpx_output="$OUTPUT_DIR/reconnaissance/httpx_live_hosts.txt"
    local takeover_output="$OUTPUT_DIR/takeover/subdomain_takeover_results.txt"
    local takeover_json="$OUTPUT_DIR/takeover/takeover_nuclei.json"
    
    if [[ ! -f "$httpx_output" ]] || [[ $(wc -l < "$httpx_output" 2>/dev/null || echo 0) -eq 0 ]]; then
        log_warning "No live hosts to check for takeover"
        return 0
    fi
    
    echo -e "${CYAN}╔═══════════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║          SUBDOMAIN TAKEOVER DETECTION                     ║${NC}"
    echo -e "${CYAN}╚═══════════════════════════════════════════════════════════╝${NC}"
    echo ""
    
    {
        echo "Subdomain Takeover Detection - $(date)"
        echo "=========================================="
        echo ""
    } > "$takeover_output"
    
    log_info "Running Nuclei takeover templates..."
    
    # Use Nuclei's takeover templates with timeout
    local nuclei_takeover_cmd=(
        nuclei
        -l "$httpx_output"
        -tags takeover
        -c "$THREADS"
        -timeout "$TIMEOUT"
        -je "$takeover_json"
    )
    
    if command -v timeout &>/dev/null; then
        timeout "$NUCLEI_SCAN_TIMEOUT" "${nuclei_takeover_cmd[@]}" 2>&1 | tee -a "$OUTPUT_DIR/scan.log" || {
            local exit_code=$?
            if [[ $exit_code -eq 124 ]]; then
                log_warning "Nuclei takeover scan timed out after $((NUCLEI_SCAN_TIMEOUT/60)) minutes"
            fi
        }
    else
        "${nuclei_takeover_cmd[@]}" 2>&1 | tee -a "$OUTPUT_DIR/scan.log" || true
    fi
    
    # Parse Nuclei results
    local nuclei_takeover_count=0
    if [[ -f "$takeover_json" ]] && [[ -s "$takeover_json" ]]; then
        nuclei_takeover_count=$(wc -l < "$takeover_json")
        
        echo "" >> "$takeover_output"
        echo "[NUCLEI TAKEOVER DETECTIONS]" >> "$takeover_output"
        echo "" >> "$takeover_output"
        
        while IFS= read -r line; do
            local name=$(echo "$line" | grep -oP '"name":"\K[^"]+' || echo "Unknown")
            local url=$(echo "$line" | grep -oP '"matched-at":"\K[^"]+' || echo "Unknown")
            local severity=$(echo "$line" | grep -oP '"severity":"\K[^"]+' || echo "info")
            
            echo "[TAKEOVER] $name - $url (Severity: $severity)" >> "$takeover_output"
            log_critical "Subdomain takeover: $url - $name"
            ((TAKEOVER_FOUND++))
        done < "$takeover_json"
    fi
    
    # Additional manual checks for common takeover signatures
    log_info "Performing manual signature checks..."
    
    local manual_count=0
    while IFS= read -r host; do
        # Get the response
        local response=$(curl -sL --max-time "$TIMEOUT" -A "$USER_AGENT" "$host" 2>/dev/null || echo "")
        
        # Check for common takeover signatures
        local signatures=(
            "The specified bucket does not exist:AWS S3"
            "NoSuchBucket:AWS S3"
            "404 - File or directory not found:Azure"
            "There is no app configured at that hostname:Heroku"
            "No such app:Heroku"
            "Project not found:GitLab Pages"
            "Not found:GitHub Pages"
            "Repository not found:Bitbucket"
            "This UserVoice subdomain is currently available:UserVoice"
            "Unrecognized domain:Fastly"
            "Trying to access your account?:Shopify"
            "Sorry, this shop is currently unavailable:Shopify"
        )
        
        for sig_pair in "${signatures[@]}"; do
            local signature=$(echo "$sig_pair" | cut -d':' -f1)
            local service=$(echo "$sig_pair" | cut -d':' -f2)
            
            if echo "$response" | grep -qi "$signature"; then
                echo "" >> "$takeover_output"
                echo "[POTENTIAL TAKEOVER] $host" >> "$takeover_output"
                echo "  Service: $service" >> "$takeover_output"
                echo "  Signature: $signature" >> "$takeover_output"
                
                log_vuln_high "Potential takeover: $host ($service)"
                ((manual_count++))
                ((TAKEOVER_FOUND++))
                
                # Save evidence
                echo "$response" > "$OUTPUT_DIR/evidence/takeover_$(echo $host | sed 's|https\?://||g' | tr '/' '_').txt"
                break
            fi
        done
        
        apply_rate_limit
        
    done < "$httpx_output"
    
    # Summary
    local total_takeover=$((nuclei_takeover_count + manual_count))
    
    echo "" >> "$takeover_output"
    echo "==========================================">> "$takeover_output"
    echo "SUMMARY" >> "$takeover_output"
    echo "==========================================">> "$takeover_output"
    echo "Nuclei Detections: $nuclei_takeover_count" >> "$takeover_output"
    echo "Manual Detections: $manual_count" >> "$takeover_output"
    echo "Total: $total_takeover" >> "$takeover_output"
    
    echo ""
    if [[ $total_takeover -gt 0 ]]; then
        echo -e "${RED}╔═══════════════════════════════════════════════════════════╗${NC}"
        echo -e "${RED}║  [!] SUBDOMAIN TAKEOVER VULNERABILITIES FOUND            ║${NC}"
        echo -e "${RED}╚═══════════════════════════════════════════════════════════╝${NC}"
        echo ""
        log_critical "Found $total_takeover potential subdomain takeover vulnerabilities!"
        echo -e "${YELLOW}[*] Details: $takeover_output${NC}"
    else
        log_success "No subdomain takeover vulnerabilities detected"
    fi
    
    echo ""
}

################################################################################
# ENDPOINT FUZZING - GOBUSTER ONLY WITH SECLISTS
################################################################################

# Endpoint fuzzing with Gobuster and SecLists
run_endpoint_fuzzing_gobuster() {
    log_info "Starting endpoint fuzzing with Gobuster..."
    echo ""
    
    local httpx_output="$OUTPUT_DIR/reconnaissance/httpx_live_hosts.txt"
    
    if [[ ! -f "$httpx_output" ]] || [[ $(wc -l < "$httpx_output" 2>/dev/null || echo 0) -eq 0 ]]; then
        log_warning "No live hosts found for fuzzing"
        return 0
    fi
    
    # Find SecLists wordlist
    local wordlist=""
    
    if [[ -n "$CUSTOM_WORDLIST" ]] && [[ -f "$CUSTOM_WORDLIST" ]]; then
        wordlist="$CUSTOM_WORDLIST"
        log_info "Using custom wordlist: $wordlist"
    else
        # Auto-detect SecLists wordlists in order of preference
        local wordlist_paths=(
            "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt"
            "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt"
            "/usr/share/seclists/Discovery/Web-Content/common.txt"
            "/usr/share/seclists/Discovery/Web-Content/raft-small-words.txt"
            "/usr/share/wordlists/dirb/common.txt"
        )
        
        for path in "${wordlist_paths[@]}"; do
            if [[ -f "$path" ]]; then
                wordlist="$path"
                log_info "Using SecLists wordlist: $(basename $wordlist)"
                break
            fi
        done
    fi
    
    if [[ -z "$wordlist" ]]; then
        log_error "No SecLists wordlist found!"
        echo ""
        echo -e "${YELLOW}Install SecLists:${NC}"
        echo "  sudo apt-get install seclists"
        echo "  OR"
        echo "  git clone https://github.com/danielmiessler/SecLists.git /usr/share/seclists"
        echo ""
        echo -e "${YELLOW}Or specify custom wordlist:${NC}"
        echo "  --wordlist /path/to/wordlist.txt"
        echo ""
        return 1
    fi
    
    local host_count=$(wc -l < "$httpx_output")
    local fuzz_output="$OUTPUT_DIR/vulnerabilities/gobuster_fuzzing_results.txt"
    
    echo -e "${CYAN}╔═══════════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║        GOBUSTER - Endpoint Fuzzing ($host_count hosts)            ║${NC}"
    echo -e "${CYAN}╚═══════════════════════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "${YELLOW}[*] Wordlist: $(basename $wordlist)${NC}"
    echo -e "${YELLOW}[*] Extensions: $FUZZ_EXTENSIONS${NC}"
    echo ""
    
    {
        echo "Gobuster Endpoint Fuzzing Results - $(date)"
        echo "Wordlist: $wordlist"
        echo "Extensions: $FUZZ_EXTENSIONS"
        echo "=========================================="
        echo ""
    } > "$fuzz_output"
    
    local total_found=0
    local current=0
    
    # Fuzz each live host
    while IFS= read -r host; do
        [[ -z "$host" ]] && continue
        ((current++))
        
        echo -e "${BLUE}[INFO]${NC} [$current/$host_count] Fuzzing: $host"
        
        local temp_output="/tmp/gobuster_$$_${RANDOM}.txt"
        
        # Build Gobuster command
        local gobuster_cmd=(
            gobuster dir
            -u "$host"
            -w "$wordlist"
            -t "$THREADS"
            -q
            -o "$temp_output"
            --timeout "${TIMEOUT}s"
            --no-error
        )
        
        # Add extensions
        if [[ -n "$FUZZ_EXTENSIONS" ]]; then
            gobuster_cmd+=(-x "$FUZZ_EXTENSIONS")
        fi
        
        # Add cookie if provided
        if [[ -n "$COOKIE" ]]; then
            gobuster_cmd+=(-c "$COOKIE")
        fi
        
        # Add user agent
        gobuster_cmd+=(-a "$USER_AGENT")
        
        # Add delay for stealth mode
        if [[ $STEALTH_MODE == true ]]; then
            gobuster_cmd+=(--delay 500ms)
        fi
        
        # Run Gobuster
        if "${gobuster_cmd[@]}" 2>&1 | tee -a "$OUTPUT_DIR/scan.log"; then
            # Parse results
            if [[ -f "$temp_output" ]] && [[ -s "$temp_output" ]]; then
                local found=$(wc -l < "$temp_output" 2>/dev/null || echo 0)
                
                if [[ $found -gt 0 ]]; then
                    echo "" >> "$fuzz_output"
                    echo "[$host]" >> "$fuzz_output"
                    cat "$temp_output" >> "$fuzz_output"
                    echo "" >> "$fuzz_output"
                    
                    echo ""
                    echo -e "${GREEN}  [+] Found $found endpoints/directories${NC}"
                    
                    # Display first 10 results
                    head -10 "$temp_output" | while IFS= read -r line; do
                        echo -e "      ${CYAN}$line${NC}"
                    done
                    
                    if [[ $found -gt 10 ]]; then
                        echo -e "      ${YELLOW}... and $((found - 10)) more${NC}"
                    fi
                    echo ""
                    
                    ((total_found += found))
                fi
            fi
        else
            log_warning "Gobuster failed for $host"
        fi
        
        # Clean up temp file
        rm -f "$temp_output" 2>/dev/null
        
        # Rate limiting between hosts
        if [[ $STEALTH_MODE == true ]]; then
            sleep 2
        fi
        
    done < "$httpx_output"
    
    echo ""
    if [[ $total_found -gt 0 ]]; then
        log_success "Endpoint fuzzing completed - Found $total_found endpoints/directories"
        echo ""
        echo -e "${YELLOW}[*] Results saved to: $fuzz_output${NC}"
    else
        log_info "Endpoint fuzzing completed - No interesting endpoints found"
    fi
    
    echo ""
}

################################################################################
# NUCLEI VULNERABILITY SCANNING
################################################################################

# Run Nuclei scanner on main target
run_nuclei_scan() {
    log_info "Starting Nuclei vulnerability scan on main target..."
    
    local nuclei_output="$OUTPUT_DIR/vulnerabilities/nuclei_results.json"
    local nuclei_report="$OUTPUT_DIR/vulnerabilities/nuclei_report.txt"
    
    # Build Nuclei command
    local nuclei_cmd=(
        nuclei
        -u "$TARGET"
        -severity "$NUCLEI_SEVERITY"
        -c "$THREADS"
        -timeout "$TIMEOUT"
        -retries 1
        -je "$nuclei_output"
    )
    
    # Add stealth options
    if [[ $STEALTH_MODE == true ]]; then
        nuclei_cmd+=(-rate-limit 5)
        log_info "Stealth mode: Rate limited to 5 req/s"
    elif [[ $RATE_LIMIT != false ]]; then
        nuclei_cmd+=(-rate-limit "$RATE_LIMIT")
    fi
    
    # Add custom templates if specified
    if [[ -n "$NUCLEI_TEMPLATES" ]]; then
        if [[ -d "$NUCLEI_TEMPLATES" ]]; then
            nuclei_cmd+=(-t "$NUCLEI_TEMPLATES")
            log_info "Using custom templates: $NUCLEI_TEMPLATES"
        else
            log_warning "Custom template directory not found: $NUCLEI_TEMPLATES"
        fi
    fi
    
    # Add tags if specified
    if [[ -n "$NUCLEI_TAGS" ]]; then
        nuclei_cmd+=(-tags "$NUCLEI_TAGS")
        log_info "Using tags: $NUCLEI_TAGS"
    fi
    
    # Add cookie if provided
    if [[ -n "$COOKIE" ]]; then
        nuclei_cmd+=(-H "Cookie: $COOKIE")
    fi
    
    # Add auth header if provided
    if [[ -n "$AUTH_HEADER" ]]; then
        nuclei_cmd+=(-H "Authorization: $AUTH_HEADER")
    fi
    
    # Run Nuclei with real-time output and timeout protection
    echo ""
    
    # Use timeout command if available
    if command -v timeout &>/dev/null; then
        if timeout "$NUCLEI_SCAN_TIMEOUT" "${nuclei_cmd[@]}" 2>&1 | tee -a "$OUTPUT_DIR/scan.log"; then
            local exit_code=${PIPESTATUS[0]}
            echo ""
            if [[ $exit_code -eq 0 ]]; then
                log_success "Nuclei scan completed on main target"
            else
                log_warning "Nuclei scan completed with exit code: $exit_code"
            fi
        else
            local exit_code=${PIPESTATUS[0]}
            echo ""
            if [[ $exit_code -eq 124 ]]; then
                log_error "Nuclei scan timed out after $((NUCLEI_SCAN_TIMEOUT/60)) minutes"
            else
                log_warning "Nuclei scan completed with exit code: $exit_code"
            fi
        fi
    else
        # No timeout available - run without protection
        log_warning "Running Nuclei without timeout protection"
        if "${nuclei_cmd[@]}" 2>&1 | tee -a "$OUTPUT_DIR/scan.log"; then
            echo ""
            log_success "Nuclei scan completed on main target"
        else
            echo ""
            log_warning "Nuclei scan completed with some errors"
        fi
    fi
    
    echo ""
    
    # Parse and display results immediately
    parse_nuclei_results "$nuclei_output" "$nuclei_report"
    
    # Show summary on terminal
    display_nuclei_summary "$nuclei_output"
}

# Run Nuclei scanner on discovered subdomains
run_nuclei_subdomain_scan() {
    log_info "Starting Nuclei vulnerability scan on discovered subdomains..."
    
    local httpx_output="$OUTPUT_DIR/reconnaissance/httpx_live_hosts.txt"
    
    if [[ ! -f "$httpx_output" ]] || [[ $(wc -l < "$httpx_output" 2>/dev/null || echo 0) -eq 0 ]]; then
        log_warning "No live hosts found. Skipping subdomain scanning."
        return 0
    fi
    
    local subdomain_count=$(wc -l < "$httpx_output")
    log_info "Found $subdomain_count live hosts to scan"
    
    local nuclei_subdomain_output="$OUTPUT_DIR/vulnerabilities/nuclei_subdomains_results.json"
    local nuclei_subdomain_report="$OUTPUT_DIR/vulnerabilities/nuclei_subdomains_report.txt"
    
    # Build Nuclei command for subdomain scanning
    local nuclei_cmd=(
        nuclei
        -l "$httpx_output"
        -severity "$NUCLEI_SEVERITY"
        -c "$THREADS"
        -timeout "$TIMEOUT"
        -retries 1
        -je "$nuclei_subdomain_output"
    )
    
    if [[ $STEALTH_MODE == true ]]; then
        nuclei_cmd+=(-rate-limit 5)
    elif [[ $RATE_LIMIT != false ]]; then
        nuclei_cmd+=(-rate-limit "$RATE_LIMIT")
    fi
    
    if [[ -n "$NUCLEI_TEMPLATES" ]] && [[ -d "$NUCLEI_TEMPLATES" ]]; then
        nuclei_cmd+=(-t "$NUCLEI_TEMPLATES")
    fi
    
    if [[ -n "$NUCLEI_TAGS" ]]; then
        nuclei_cmd+=(-tags "$NUCLEI_TAGS")
    fi
    
    if [[ -n "$COOKIE" ]]; then
        nuclei_cmd+=(-H "Cookie: $COOKIE")
    fi
    
    if [[ -n "$AUTH_HEADER" ]]; then
        nuclei_cmd+=(-H "Authorization: $AUTH_HEADER")
    fi
    
    echo ""
    
    # Use timeout command if available
    if command -v timeout &>/dev/null; then
        if timeout "$NUCLEI_SCAN_TIMEOUT" "${nuclei_cmd[@]}" 2>&1 | tee -a "$OUTPUT_DIR/scan.log"; then
            local exit_code=${PIPESTATUS[0]}
            echo ""
            if [[ $exit_code -eq 0 ]]; then
                log_success "Subdomain scan completed"
            else
                log_warning "Subdomain scan completed with exit code: $exit_code"
            fi
        else
            local exit_code=${PIPESTATUS[0]}
            echo ""
            if [[ $exit_code -eq 124 ]]; then
                log_error "Nuclei subdomain scan timed out after $((NUCLEI_SCAN_TIMEOUT/60)) minutes"
            else
                log_warning "Subdomain scan completed with exit code: $exit_code"
            fi
        fi
    else
        # No timeout available - run without protection
        log_warning "Running Nuclei without timeout protection"
        if "${nuclei_cmd[@]}" 2>&1 | tee -a "$OUTPUT_DIR/scan.log"; then
            echo ""
            log_success "Subdomain scan completed"
        else
            echo ""
            log_warning "Subdomain scan completed with some errors"
        fi
    fi
    
    echo ""
    
    parse_nuclei_results "$nuclei_subdomain_output" "$nuclei_subdomain_report"
    display_nuclei_summary "$nuclei_subdomain_output"
}

# Parse Nuclei JSON output
parse_nuclei_results() {
    local json_file="$1"
    local report_file="$2"
    
    if [[ ! -f "$json_file" ]]; then
        log_warning "No Nuclei results found"
        echo "No vulnerabilities detected by Nuclei" > "$report_file"
        return
    fi
    
    if [[ ! -s "$json_file" ]]; then
        log_info "Nuclei scan completed with no findings"
        echo "No vulnerabilities detected by Nuclei" > "$report_file"
        return
    fi
    
    log_info "Parsing Nuclei results..."
    
    {
        echo "╔══════════════════════════════════════════════════════════════╗"
        echo "║              NUCLEI VULNERABILITY REPORT                     ║"
        echo "╚══════════════════════════════════════════════════════════════╝"
        echo ""
        echo "Scan Date: $(date)"
        echo "Target: $TARGET"
        echo ""
        echo "=========================================="
        echo "FINDINGS"
        echo "=========================================="
        echo ""
    } > "$report_file"
    
    # Count vulnerabilities by severity
    local critical_count=0
    local high_count=0
    local medium_count=0
    local low_count=0
    local info_count=0
    
    while IFS= read -r line; do
        # Extract fields using grep and sed
        local template_id=$(echo "$line" | grep -oP '"template-id":"\K[^"]+' || echo "unknown")
        local severity=$(echo "$line" | grep -oP '"severity":"\K[^"]+' || echo "unknown")
        local name=$(echo "$line" | grep -oP '"name":"\K[^"]+' || echo "unknown")
        local matched_at=$(echo "$line" | grep -oP '"matched-at":"\K[^"]+' || echo "$TARGET")
        
        # Count by severity
        case "$severity" in
            critical) ((critical_count++)); ((VULN_CRITICAL++)) ;;
            high) ((high_count++)); ((VULN_HIGH++)) ;;
            medium) ((medium_count++)); ((VULN_MEDIUM++)) ;;
            low) ((low_count++)); ((VULN_LOW++)) ;;
            info) ((info_count++)); ((VULN_INFO++)) ;;
        esac
        
        # Add to report
        {
            echo "---"
            echo "[$(echo $severity | tr '[:lower:]' '[:upper:]')] $name"
            echo "Template: $template_id"
            echo "URL: $matched_at"
            echo ""
        } >> "$report_file"
        
    done < <(cat "$json_file" 2>/dev/null)
    
    # Summary
    {
        echo ""
        echo "=========================================="
        echo "SUMMARY"
        echo "=========================================="
        echo "Critical: $critical_count"
        echo "High:     $high_count"
        echo "Medium:   $medium_count"
        echo "Low:      $low_count"
        echo "Info:     $info_count"
        echo ""
        echo "Total:    $((critical_count + high_count + medium_count + low_count + info_count))"
    } >> "$report_file"
    
    log_success "Nuclei results parsed: $((critical_count + high_count + medium_count + low_count + info_count)) findings"
}

# Display Nuclei summary on terminal
display_nuclei_summary() {
    local json_file="$1"
    
    if [[ ! -f "$json_file" ]] || [[ ! -s "$json_file" ]]; then
        echo ""
        echo -e "${WHITE}╔═══════════════════════════════════════════════════════════╗${NC}"
        echo -e "${WHITE}║           NUCLEI SCAN RESULTS SUMMARY                     ║${NC}"
        echo -e "${WHITE}╚═══════════════════════════════════════════════════════════╝${NC}"
        echo ""
        echo -e "${GREEN}[✓] No vulnerabilities detected by Nuclei${NC}"
        echo ""
        return
    fi
    
    echo ""
    echo -e "${WHITE}╔═══════════════════════════════════════════════════════════╗${NC}"
    echo -e "${WHITE}║           NUCLEI SCAN RESULTS SUMMARY                     ║${NC}"
    echo -e "${WHITE}╚═══════════════════════════════════════════════════════════╝${NC}"
    echo ""
    
    # Count by severity
    local critical=$(grep -c '"severity":"critical"' "$json_file" 2>/dev/null || echo "0")
    local high=$(grep -c '"severity":"high"' "$json_file" 2>/dev/null || echo "0")
    local medium=$(grep -c '"severity":"medium"' "$json_file" 2>/dev/null || echo "0")
    local low=$(grep -c '"severity":"low"' "$json_file" 2>/dev/null || echo "0")
    local info=$(grep -c '"severity":"info"' "$json_file" 2>/dev/null || echo "0")
    
    # Ensure they are numbers
    critical=${critical:-0}
    high=${high:-0}
    medium=${medium:-0}
    low=${low:-0}
    info=${info:-0}
    
    local total=$((critical + high + medium + low + info))
    
    printf "${RED}%-20s %5d${NC}\n" "[CRITICAL]" "$critical"
    printf "${RED}%-20s %5d${NC}\n" "[HIGH]" "$high"
    printf "${YELLOW}%-20s %5d${NC}\n" "[MEDIUM]" "$medium"
    printf "${CYAN}%-20s %5d${NC}\n" "[LOW]" "$low"
    printf "${BLUE}%-20s %5d${NC}\n" "[INFO]" "$info"
    echo "───────────────────────────────────"
    printf "${WHITE}%-20s %5d${NC}\n" "[TOTAL]" "$total"
    echo ""
    
    # Show top findings
    if [[ $critical -gt 0 ]] || [[ $high -gt 0 ]]; then
        echo -e "${RED}[!] CRITICAL/HIGH SEVERITY FINDINGS:${NC}"
        echo ""
        
        grep -E '"severity":"(critical|high)"' "$json_file" 2>/dev/null | \
            grep -oP '"name":"\K[^"]+' | head -5 | while IFS= read -r finding; do
            echo -e "  ${RED}[×]${NC} $finding"
        done
        echo ""
    fi
    
    if [[ $total -eq 0 ]]; then
        echo -e "${GREEN}[✓] No vulnerabilities detected by Nuclei${NC}"
    else
        local report_name=$(basename "$json_file" .json)_report.txt
        echo -e "${YELLOW}[*] Detailed report: $OUTPUT_DIR/vulnerabilities/$report_name${NC}"
    fi
    
    echo ""
}

################################################################################
# PASSIVE RECONNAISSANCE
################################################################################

run_passive_recon() {
    log_info "Starting passive reconnaissance..."
    echo ""
    
    # WHOIS
    echo -e "${BLUE}[1/4]${NC} WHOIS Lookup..."
    (whois "$DOMAIN" > "$OUTPUT_DIR/reconnaissance/whois.txt" 2>&1 || echo "WHOIS failed" > "$OUTPUT_DIR/reconnaissance/whois.txt") &
    local whois_pid=$!
    
    # DNS enumeration
    echo -e "${BLUE}[2/4]${NC} DNS Enumeration..."
    (
        {
            echo "=== DNS Records ==="
            for type in A AAAA MX NS TXT SOA CNAME; do
                echo "[$type]"
                dig +short $type "$DOMAIN" 2>/dev/null || echo "No records"
            done
        } > "$OUTPUT_DIR/reconnaissance/dns.txt"
    ) &
    local dns_pid=$!
    
    # Certificate transparency
    echo -e "${BLUE}[3/4]${NC} Certificate Transparency Logs..."
    (
        curl -s "https://crt.sh/?q=%25.$DOMAIN&output=json" 2>/dev/null | \
            grep -Po '"name_value":"\K[^"]*' | sed 's/\*\.//g' | sort -u > "$OUTPUT_DIR/reconnaissance/crt_sh_subdomains.txt" 2>/dev/null || \
            touch "$OUTPUT_DIR/reconnaissance/crt_sh_subdomains.txt"
    ) &
    local crt_pid=$!
    
    # Wayback Machine
    echo -e "${BLUE}[4/4]${NC} Wayback Machine Historical URLs..."
    (
        curl -s "http://web.archive.org/cdx/search/cdx?url=*.$DOMAIN/*&output=txt&collapse=urlkey" 2>/dev/null | \
            awk '{print $3}' | sort -u | head -100 > "$OUTPUT_DIR/reconnaissance/wayback_urls.txt" 2>/dev/null || \
            touch "$OUTPUT_DIR/reconnaissance/wayback_urls.txt"
    ) &
    local wayback_pid=$!
    
    # Wait for all background jobs
    wait $whois_pid $dns_pid $crt_pid $wayback_pid 2>/dev/null
    
    # Display results
    echo ""
    echo -e "${WHITE}╔═══════════════════════════════════════════════════════════╗${NC}"
    echo -e "${WHITE}║           PASSIVE RECONNAISSANCE RESULTS                  ║${NC}"
    echo -e "${WHITE}╚═══════════════════════════════════════════════════════════╝${NC}"
    echo ""
    
    # Show DNS records
    echo -e "${CYAN}DNS Records:${NC}"
    if [[ -f "$OUTPUT_DIR/reconnaissance/dns.txt" ]]; then
        echo -e "${GREEN}$(grep -E "^\[A\]" -A 1 "$OUTPUT_DIR/reconnaissance/dns.txt" | grep -v "^\[" | grep -v "^--" | head -3)${NC}"
    fi
    echo ""
    
    # Show certificate transparency results
    local crt_count=$(wc -l < "$OUTPUT_DIR/reconnaissance/crt_sh_subdomains.txt" 2>/dev/null || echo 0)
    echo -e "${CYAN}Certificate Transparency: ${WHITE}$crt_count subdomains${NC}"
    if [[ $crt_count -gt 0 ]]; then
        echo ""
        head -10 "$OUTPUT_DIR/reconnaissance/crt_sh_subdomains.txt" | while IFS= read -r subdomain; do
            echo -e "  ${GREEN}[+]${NC} $subdomain"
        done
        if [[ $crt_count -gt 10 ]]; then
            echo -e "  ${YELLOW}[*] Additional $((crt_count - 10)) subdomains found${NC}"
        fi
    fi
    echo ""
    
    # Show historical URLs
    local wayback_count=$(wc -l < "$OUTPUT_DIR/reconnaissance/wayback_urls.txt" 2>/dev/null || echo 0)
    echo -e "${CYAN}Historical URLs (Wayback Machine): ${WHITE}$wayback_count${NC}"
    if [[ $wayback_count -gt 0 ]]; then
        echo ""
        head -10 "$OUTPUT_DIR/reconnaissance/wayback_urls.txt" | while IFS= read -r url; do
            echo -e "  ${GREEN}[+]${NC} $url"
        done
        if [[ $wayback_count -gt 10 ]]; then
            echo -e "  ${YELLOW}[*] Additional $((wayback_count - 10)) URLs archived${NC}"
        fi
    fi
    echo ""
    
    log_success "Passive reconnaissance completed"
}

################################################################################
# MAIN EXECUTION
################################################################################

# Main vulnerability assessment function
run_all_checks() {
    log_info "Starting comprehensive vulnerability assessment..."
    echo ""
    
    # Phase 0: Passive Reconnaissance
    log_info "═══════════════════════════════════════════"
    log_info "Phase 0: Passive Reconnaissance"
    log_info "═══════════════════════════════════════════"
    run_passive_recon || log_warning "Passive recon completed with errors"
    echo ""
    
    # Phase 1: Subdomain Enumeration (Subfinder ONLY)
    log_info "═══════════════════════════════════════════"
    log_info "Phase 1: Subdomain Enumeration (Subfinder)"
    log_info "═══════════════════════════════════════════"
    enumerate_subdomains_subfinder || log_warning "Subfinder enumeration encountered errors"
    
    # Phase 2: Live Host Verification (httpx ONLY)
    log_info "═══════════════════════════════════════════"
    log_info "Phase 2: Live Host Verification (httpx)"
    log_info "═══════════════════════════════════════════"
    verify_live_hosts_httpx || log_warning "httpx verification encountered errors"
    
    # Phase 2.5: Subdomain Takeover Detection
    log_info "═══════════════════════════════════════════"
    log_info "Phase 2.5: Subdomain Takeover Detection"
    log_info "═══════════════════════════════════════════"
    check_subdomain_takeover || log_warning "Takeover detection encountered errors"
    
    # Phase 3: Endpoint Fuzzing (Gobuster ONLY with SecLists)
    log_info "═══════════════════════════════════════════"
    log_info "Phase 3: Endpoint Fuzzing (Gobuster + SecLists)"
    log_info "═══════════════════════════════════════════"
    run_endpoint_fuzzing_gobuster || log_warning "Gobuster fuzzing encountered errors"
    
    # Phase 4: Nuclei Vulnerability Scanning (Main Target)
    log_info "═══════════════════════════════════════════"
    log_info "Phase 4: Nuclei Scan (Main Target)"
    log_info "═══════════════════════════════════════════"
    run_nuclei_scan
    
    # Phase 5: Nuclei Subdomain Scanning
    echo ""
    log_info "═══════════════════════════════════════════"
    log_info "Phase 5: Nuclei Scan (Subdomains)"
    log_info "═══════════════════════════════════════════"
    run_nuclei_subdomain_scan
    
    log_success "Vulnerability assessment completed"
}

# Generate comprehensive report
generate_report() {
    log_info "Generating comprehensive security report..."
    
    local report="$OUTPUT_DIR/reports/executive_summary.txt"
    local total_vulns=$((VULN_CRITICAL + VULN_HIGH + VULN_MEDIUM + VULN_LOW))
    
    {
        echo "╔══════════════════════════════════════════════════════════════╗"
        echo "║        PENETRATION TEST EXECUTIVE SUMMARY                    ║"
        echo "╚══════════════════════════════════════════════════════════════╝"
        echo ""
        echo "Target: $TARGET"
        echo "Domain: $DOMAIN"
        echo "Scan Date: $(date)"
        echo "Scan Duration: $SECONDS seconds"
        echo ""
        echo "=========================================="
        echo "TOOL STACK USED"
        echo "=========================================="
        echo "Subdomain Enumeration: Subfinder"
        echo "Live Host Verification: httpx"
        echo "Endpoint Fuzzing: Gobuster (SecLists)"
        echo "Vulnerability Assessment: Nuclei"
        echo "Subdomain Takeover: Nuclei + Custom checks"
        echo "Nuclei Scan Timeout: $NUCLEI_SCAN_TIMEOUT seconds"
        echo ""
        echo "=========================================="
        echo "VULNERABILITY SUMMARY"
        echo "=========================================="
        echo ""
        printf "%-20s %5d\n" "Critical:" "$VULN_CRITICAL"
        printf "%-20s %5d\n" "High:" "$VULN_HIGH"
        printf "%-20s %5d\n" "Medium:" "$VULN_MEDIUM"
        printf "%-20s %5d\n" "Low:" "$VULN_LOW"
        printf "%-20s %5d\n" "Info:" "$VULN_INFO"
        echo "----------------------------------------"
        printf "%-20s %5d\n" "Total:" "$total_vulns"
        echo ""
        printf "%-20s %5d\n" "Subdomain Takeover:" "$TAKEOVER_FOUND"
        echo ""
        
        # Risk assessment
        if [[ $VULN_CRITICAL -gt 0 ]] || [[ $TAKEOVER_FOUND -gt 0 ]]; then
            echo "╔═══════════════════════════════════════╗"
            echo "║  RISK LEVEL: CRITICAL                 ║"
            echo "╚═══════════════════════════════════════╝"
            echo ""
            echo "[!] IMMEDIATE ACTION REQUIRED"
        elif [[ $VULN_HIGH -gt 0 ]]; then
            echo "RISK LEVEL: HIGH"
        elif [[ $VULN_MEDIUM -gt 0 ]]; then
            echo "RISK LEVEL: MEDIUM"
        elif [[ $total_vulns -gt 0 ]]; then
            echo "RISK LEVEL: LOW"
        else
            echo "RISK LEVEL: MINIMAL"
        fi
        
        echo ""
        echo "=========================================="
        echo "RECONNAISSANCE SUMMARY"
        echo "=========================================="
        
        # Subfinder results
        if [[ -f "$OUTPUT_DIR/reconnaissance/subfinder_results.txt" ]]; then
            local sub_count=$(wc -l < "$OUTPUT_DIR/reconnaissance/subfinder_results.txt" 2>/dev/null || echo 0)
            printf "%-30s %5d\n" "Subdomains (Subfinder):" "$sub_count"
        fi
        
        # httpx results
        if [[ -f "$OUTPUT_DIR/reconnaissance/httpx_live_hosts.txt" ]]; then
            local live_count=$(wc -l < "$OUTPUT_DIR/reconnaissance/httpx_live_hosts.txt" 2>/dev/null || echo 0)
            printf "%-30s %5d\n" "Live Hosts (httpx):" "$live_count"
        fi
        
        # Gobuster results
        if [[ -f "$OUTPUT_DIR/vulnerabilities/gobuster_fuzzing_results.txt" ]]; then
            local endpoint_count=$(grep -c "Status:" "$OUTPUT_DIR/vulnerabilities/gobuster_fuzzing_results.txt" 2>/dev/null || echo 0)
            printf "%-30s %5d\n" "Endpoints (Gobuster):" "$endpoint_count"
        fi
        
        echo ""
        echo "=========================================="
        echo "DETAILED REPORTS"
        echo "=========================================="
        echo ""
        echo "Reconnaissance:"
        echo "  [*] $OUTPUT_DIR/reconnaissance/subfinder_results.txt"
        echo "  [*] $OUTPUT_DIR/reconnaissance/httpx_live_hosts.txt"
        echo "  [*] $OUTPUT_DIR/reconnaissance/httpx_results.json"
        echo ""
        
        echo "Fuzzing:"
        echo "  [*] $OUTPUT_DIR/vulnerabilities/gobuster_fuzzing_results.txt"
        echo ""
        
        echo "Nuclei Scans:"
        echo "  [*] $OUTPUT_DIR/vulnerabilities/nuclei_report.txt (Main Target)"
        echo "  [*] $OUTPUT_DIR/vulnerabilities/nuclei_results.json"
        
        if [[ -f "$OUTPUT_DIR/vulnerabilities/nuclei_subdomains_results.json" ]]; then
            echo "  [*] $OUTPUT_DIR/vulnerabilities/nuclei_subdomains_report.txt (Subdomains)"
            echo "  [*] $OUTPUT_DIR/vulnerabilities/nuclei_subdomains_results.json"
        fi
        echo ""
        
        if [[ $TAKEOVER_FOUND -gt 0 ]]; then
            echo "Subdomain Takeover:"
            echo "  [*] $OUTPUT_DIR/takeover/subdomain_takeover_results.txt"
            echo ""
        fi
        
    } > "$report"
    
    # Display report
    cat "$report"
    
    log_success "Executive summary generated: $report"
}

# Main function
main() {
    local start_time=$(date +%s)
    
    print_banner
    parse_args "$@"
    setup
    
    # Set trap for cleanup
    trap 'log_error "Script interrupted"; exit 1' INT TERM
    
    echo ""
    log_info "╔══════════════════════════════════════════╗"
    log_info "║  Security Assessment Starting...         ║"
    log_info "╚══════════════════════════════════════════╝"
    echo ""
    
    if [[ $PASSIVE_ONLY == true ]]; then
        log_info "Running passive reconnaissance only"
        run_passive_recon || log_error "Passive recon encountered errors"
        enumerate_subdomains_subfinder || log_error "Subfinder enumeration encountered errors"
        verify_live_hosts_httpx || log_error "httpx verification encountered errors"
    else
        # Run full assessment
        run_all_checks || log_warning "Some checks encountered errors"
    fi
    
    # Wait for any remaining background jobs
    wait 2>/dev/null
    
    echo ""
    log_info "═══════════════════════════════════════════"
    log_info "Generating Reports"
    log_info "═══════════════════════════════════════════"
    echo ""
    
    # Generate report
    generate_report || log_error "Failed to generate report"
    
    local end_time=$(date +%s)
    local duration=$((end_time - start_time))
    
    echo ""
    log_success "╔══════════════════════════════════════════╗"
    log_success "║  Scan Completed Successfully!            ║"
    log_success "╚══════════════════════════════════════════╝"
    echo ""
    log_info "Duration: ${duration}s ($(($duration / 60))m $(($duration % 60))s)"
    log_info "Results: $OUTPUT_DIR"
    echo ""
    
    # Final summary
    echo -e "${WHITE}═══════════════════════════════════════════════════════════${NC}"
    echo -e "${WHITE}SCAN SUMMARY${NC}"
    echo -e "${WHITE}═══════════════════════════════════════════════════════════${NC}"
    printf "${RED}%-30s %5d${NC}\n" "Critical Vulnerabilities:" "$VULN_CRITICAL"
    printf "${RED}%-30s %5d${NC}\n" "High Vulnerabilities:" "$VULN_HIGH"
    printf "${YELLOW}%-30s %5d${NC}\n" "Medium Vulnerabilities:" "$VULN_MEDIUM"
    printf "${CYAN}%-30s %5d${NC}\n" "Low Vulnerabilities:" "$VULN_LOW"
    printf "${BLUE}%-30s %5d${NC}\n" "Info Vulnerabilities:" "$VULN_INFO"
    printf "${RED}%-30s %5d${NC}\n" "Subdomain Takeovers:" "$TAKEOVER_FOUND"
    echo -e "${WHITE}═══════════════════════════════════════════════════════════${NC}"
    echo ""
}

# Execute
main "$@"
#!/usr/bin/env bash
#
# recon.sh — Automated web recon workflow
# Core stack: subfinder, httpx, katana, nuclei, ffuf
#
# Usage: ./recon.sh -d target.com [-w wordlist.txt] [-o output_dir]
#
# Educational / authorized security testing only.
# You must have explicit written permission to test the target.

set -u  # treat unset vars as errors; we deliberately avoid -e so one
        # failed tool doesn't kill the whole run

# ---------- defaults ----------
DOMAIN=""
OUTDIR=""
WORDLIST="/usr/share/seclists/Discovery/Web-Content/common.txt"
THREADS=100
LOGFILE=""

# ---------- colors ----------
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'

usage() {
    echo "Usage: $0 -d <domain> [-w wordlist] [-o output_dir] [-t threads]"
    echo "  -d  Target domain (required), e.g. target.com"
    echo "  -w  Wordlist for ffuf directory bruteforce (default: seclists common.txt)"
    echo "  -o  Output directory (default: recon/<domain>)"
    echo "  -t  Threads for ffuf/httpx (default: 100)"
    exit 1
}

while getopts "d:w:o:t:h" opt; do
    case "$opt" in
        d) DOMAIN="$OPTARG" ;;
        w) WORDLIST="$OPTARG" ;;
        o) OUTDIR="$OPTARG" ;;
        t) THREADS="$OPTARG" ;;
        h) usage ;;
        *) usage ;;
    esac
done

if [[ -z "$DOMAIN" ]]; then
    echo -e "${RED}[!] Domain is required.${NC}"
    usage
fi

OUTDIR="${OUTDIR:-recon/$DOMAIN}"
mkdir -p "$OUTDIR"/{subdomains,urls,scans,ffuf,logs}
LOGFILE="$OUTDIR/logs/recon.log"
touch "$LOGFILE"

# ---------- logging helpers ----------
log()  { echo -e "$(date '+%Y-%m-%d %H:%M:%S') $*" | tee -a "$LOGFILE"; }
info() { log "${BLUE}[*]${NC} $*"; }
ok()   { log "${GREEN}[+]${NC} $*"; }
warn() { log "${YELLOW}[!]${NC} $*"; }
err()  { log "${RED}[x]${NC} $*"; }

# ---------- authorization gate ----------
confirm_authorization() {
    echo -e "${YELLOW}This script performs active scanning against: ${DOMAIN}${NC}"
    read -rp "Confirm you are authorized to test this target [y/N]: " ans
    case "$ans" in
        [yY]|[yY][eE][sS]) ;;
        *) err "Authorization not confirmed. Aborting."; exit 1 ;;
    esac
}

# ---------- tool availability check ----------
require_tool() {
    local tool="$1"
    if ! command -v "$tool" &>/dev/null; then
        warn "'$tool' not found in PATH — steps requiring it will be skipped."
        return 1
    fi
    return 0
}

# ---------- safe step runner ----------
# Runs a command, never lets a failure kill the script, logs result.
run_step() {
    local desc="$1"; shift
    info "Starting: $desc"
    if "$@" >>"$LOGFILE" 2>&1; then
        ok "Completed: $desc"
        return 0
    else
        err "Failed: $desc (continuing)"
        return 1
    fi
}

# ---------- preflight ----------
info "Checking tool availability..."
HAVE_SUBFINDER=0; HAVE_HTTPX=0; HAVE_KATANA=0; HAVE_NUCLEI=0; HAVE_FFUF=0

require_tool subfinder && HAVE_SUBFINDER=1
require_tool httpx     && HAVE_HTTPX=1
require_tool katana    && HAVE_KATANA=1
require_tool nuclei    && HAVE_NUCLEI=1
require_tool ffuf      && HAVE_FFUF=1

if [[ $((HAVE_SUBFINDER + HAVE_HTTPX + HAVE_KATANA + HAVE_NUCLEI + HAVE_FFUF)) -eq 0 ]]; then
    err "None of the core tools (subfinder, httpx, katana, nuclei, ffuf) were found. Aborting."
    exit 1
fi

confirm_authorization

START_TIME=$(date +%s)
info "Recon started for: $DOMAIN"
info "Output directory: $OUTDIR"

# =====================================================
# 1. Passive subdomain enumeration — subfinder
# =====================================================
SUBS_FILE="$OUTDIR/subdomains/subfinder.txt"
ALL_SUBS="$OUTDIR/subdomains/all_subs.txt"

if [[ $HAVE_SUBFINDER -eq 1 ]]; then
    run_step "Subdomain enumeration (subfinder)" \
        bash -c "subfinder -d '$DOMAIN' -silent -o '$SUBS_FILE'"
    [[ -s "$SUBS_FILE" ]] && sort -u "$SUBS_FILE" -o "$ALL_SUBS"
else
    warn "Skipping subdomain enumeration — subfinder unavailable."
fi

# Always seed the root domain so downstream steps have something to work with
echo "$DOMAIN" >> "${ALL_SUBS:-$OUTDIR/subdomains/all_subs.txt}"
ALL_SUBS="$OUTDIR/subdomains/all_subs.txt"
sort -u -o "$ALL_SUBS" "$ALL_SUBS" 2>/dev/null

SUB_COUNT=$( [[ -f "$ALL_SUBS" ]] && wc -l < "$ALL_SUBS" || echo 0 )
ok "Subdomains collected: $SUB_COUNT"

# =====================================================
# 2. Live host discovery — httpx
# =====================================================
LIVE_FILE="$OUTDIR/subdomains/live.txt"
LIVE_URLS="$OUTDIR/subdomains/live_urls.txt"

if [[ $HAVE_HTTPX -eq 1 && -s "$ALL_SUBS" ]]; then
    run_step "Live host probing (httpx)" \
        bash -c "cat '$ALL_SUBS' | httpx -silent -threads '$THREADS' -title -tech-detect -status-code -follow-redirects -o '$LIVE_FILE'"
    if [[ -s "$LIVE_FILE" ]]; then
        awk '{print $1}' "$LIVE_FILE" | sort -u > "$LIVE_URLS"
    fi
else
    warn "Skipping live host probing — httpx unavailable or no subdomains found."
fi

LIVE_COUNT=$( [[ -f "$LIVE_URLS" ]] && wc -l < "$LIVE_URLS" || echo 0 )
ok "Live hosts: $LIVE_COUNT"

# =====================================================
# 3. URL collection — katana
# =====================================================
URLS_FILE="$OUTDIR/urls/katana.txt"
ALL_URLS="$OUTDIR/urls/all_urls.txt"

if [[ $HAVE_KATANA -eq 1 && -s "$LIVE_URLS" ]]; then
    run_step "URL crawling (katana)" \
        bash -c "katana -list '$LIVE_URLS' -silent -jc -kf all -d 3 -o '$URLS_FILE'"
    [[ -s "$URLS_FILE" ]] && sort -u "$URLS_FILE" -o "$ALL_URLS"
else
    warn "Skipping URL crawling — katana unavailable or no live hosts."
fi

URL_COUNT=$( [[ -f "$ALL_URLS" ]] && wc -l < "$ALL_URLS" || echo 0 )
ok "URLs collected: $URL_COUNT"

# Derived filters (cheap, pure-bash, always attempted if all_urls exists)
if [[ -s "$ALL_URLS" ]]; then
    grep -E '\.json|\.xml|\.env|\.bak|\.zip|\.log|\.sql' "$ALL_URLS" > "$OUTDIR/urls/interesting_extensions.txt" 2>/dev/null
    grep -i 'admin' "$ALL_URLS" > "$OUTDIR/urls/admin_panels.txt" 2>/dev/null
    grep -i 'api' "$ALL_URLS" > "$OUTDIR/urls/api_endpoints.txt" 2>/dev/null
    grep '=' "$ALL_URLS" > "$OUTDIR/urls/params.txt" 2>/dev/null
    ok "Derived URL filters written to $OUTDIR/urls/"
fi

# =====================================================
# 4. Directory bruteforce — ffuf (run against root + top live hosts to keep it fast)
# =====================================================
if [[ $HAVE_FFUF -eq 1 ]]; then
    if [[ ! -f "$WORDLIST" ]]; then
        warn "Wordlist not found at $WORDLIST — skipping ffuf bruteforce."
    elif [[ -s "$LIVE_URLS" ]]; then
        info "Running ffuf directory bruteforce on live hosts (this may take a while)..."
        while read -r host; do
            [[ -z "$host" ]] && continue
            safe_name=$(echo "$host" | sed 's#https\?://##; s#[/:]#_#g')
            out_json="$OUTDIR/ffuf/${safe_name}.json"
            run_step "ffuf on $host" \
                ffuf -u "${host}/FUZZ" -w "$WORDLIST" \
                     -mc 200,204,301,302,307,401,403 \
                     -t "$THREADS" -of json -o "$out_json" -s
        done < "$LIVE_URLS"
    else
        warn "Skipping ffuf — no live hosts discovered."
    fi
else
    warn "Skipping directory bruteforce — ffuf unavailable."
fi

# =====================================================
# 5. Vulnerability scanning — nuclei
# =====================================================
NUCLEI_OUT="$OUTDIR/scans/nuclei_results.txt"

if [[ $HAVE_NUCLEI -eq 1 && -s "$LIVE_URLS" ]]; then
    run_step "Vulnerability scanning (nuclei)" \
        bash -c "nuclei -l '$LIVE_URLS' -severity low,medium,high,critical -o '$NUCLEI_OUT'"
else
    warn "Skipping nuclei scan — nuclei unavailable or no live hosts."
fi

NUCLEI_COUNT=$( [[ -f "$NUCLEI_OUT" ]] && wc -l < "$NUCLEI_OUT" || echo 0 )
ok "Nuclei findings: $NUCLEI_COUNT"

# =====================================================
# Summary
# =====================================================
END_TIME=$(date +%s)
DURATION=$((END_TIME - START_TIME))

SUMMARY_FILE="$OUTDIR/SUMMARY.txt"
{
    echo "Recon Summary for $DOMAIN"
    echo "=========================="
    echo "Run date:        $(date)"
    echo "Duration:        ${DURATION}s"
    echo "Subdomains:      $SUB_COUNT  -> $ALL_SUBS"
    echo "Live hosts:      $LIVE_COUNT -> $LIVE_URLS"
    echo "URLs collected:  $URL_COUNT  -> $ALL_URLS"
    echo "Nuclei findings: $NUCLEI_COUNT -> $NUCLEI_OUT"
    echo "ffuf results:    $OUTDIR/ffuf/*.json"
    echo "Full log:        $LOGFILE"
} | tee "$SUMMARY_FILE"

ok "Recon complete in ${DURATION}s. Summary: $SUMMARY_FILE"

#!/usr/bin/env bash
#
# install_recon_tools.sh — installs core recon tooling:
#   Go, subfinder, httpx, katana, nuclei, ffuf, seclists
#
# Usage: ./install_recon_tools.sh
# Tested for Debian/Ubuntu-based systems. Run as a normal user (uses sudo where needed).

set -u

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'
info() { echo -e "${BLUE}[*]${NC} $*"; }
ok()   { echo -e "${GREEN}[+]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
err()  { echo -e "${RED}[x]${NC} $*"; }

GO_VERSION="1.22.5"
GO_TARBALL="go${GO_VERSION}.linux-amd64.tar.gz"
GO_URL="https://go.dev/dl/${GO_TARBALL}"

# ---------- 1. System dependencies ----------
info "Updating package lists and installing base dependencies..."
if sudo apt update -y && sudo apt install -y git curl wget unzip build-essential; then
    ok "Base dependencies installed."
else
    err "Failed to install base dependencies. Check your package manager / network."
    exit 1
fi

# ---------- 2. Go toolchain ----------
if command -v go &>/dev/null; then
    ok "Go already installed: $(go version)"
else
    info "Installing Go ${GO_VERSION}..."
    if wget -q "$GO_URL" -O "/tmp/${GO_TARBALL}"; then
        sudo rm -rf /usr/local/go
        sudo tar -C /usr/local -xzf "/tmp/${GO_TARBALL}"
        rm -f "/tmp/${GO_TARBALL}"
        ok "Go installed to /usr/local/go"
    else
        err "Failed to download Go. Aborting Go install — tools below will likely fail."
    fi
fi

# Ensure PATH covers Go binaries for this script's session
export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin"

# Persist PATH additions for future shells (idempotent).
# Detect the user's actual login shell rather than assuming bash —
# Kali's default interactive shell is zsh, which reads ~/.zshrc, not ~/.bashrc.
PATH_LINE='export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin"'

RC_FILES=()
case "$(basename "${SHELL:-bash}")" in
    zsh)  RC_FILES+=("$HOME/.zshrc") ;;
    bash) RC_FILES+=("$HOME/.bashrc") ;;
    *)    RC_FILES+=("$HOME/.profile") ;;
esac

# Also cover the other common shell file in case the user switches shells later.
[[ -f "$HOME/.bashrc" ]] && RC_FILES+=("$HOME/.bashrc")
[[ -f "$HOME/.zshrc" ]]  && RC_FILES+=("$HOME/.zshrc")

# Deduplicate the list
mapfile -t RC_FILES < <(printf "%s\n" "${RC_FILES[@]}" | sort -u)

for rc in "${RC_FILES[@]}"; do
    if ! grep -qF "$PATH_LINE" "$rc" 2>/dev/null; then
        echo "$PATH_LINE" >> "$rc"
        info "Added Go paths to $rc"
    fi
done
info "Restart your shell or run: source ${RC_FILES[0]}"

if ! command -v go &>/dev/null; then
    err "'go' command still not found after install. Fix Go installation before continuing."
    exit 1
fi

ok "Using $(go version)"

# ---------- 3. Go-based recon tools ----------
install_go_tool() {
    local name="$1"
    local pkg="$2"
    info "Installing $name..."
    if go install "$pkg" 2>&1 | tee /tmp/install_${name}.log | grep -qi error; then
        err "Possible error installing $name — check /tmp/install_${name}.log"
    elif command -v "$name" &>/dev/null; then
        ok "$name installed: $(command -v "$name")"
    else
        warn "$name install ran but binary not found in PATH yet (may need shell restart)."
    fi
}

install_go_tool "subfinder" "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
install_go_tool "httpx"     "github.com/projectdiscovery/httpx/cmd/httpx@latest"
install_go_tool "katana"    "github.com/projectdiscovery/katana/cmd/katana@latest"
install_go_tool "ffuf"      "github.com/ffuf/ffuf/v2@latest"

# ---------- nuclei: use prebuilt release binary instead of `go install` ----------
# nuclei v3's dependency tree is large (cloud SDKs, protocol libs, etc.) and
# building from source is slow and prone to false-failure on slower links.
# The official release binary avoids that entirely.
install_nuclei_binary() {
    info "Installing nuclei (prebuilt release binary)..."

    local api_url="https://api.github.com/repos/projectdiscovery/nuclei/releases/latest"
    local version
    version=$(curl -fsSL "$api_url" 2>/tmp/nuclei_version.log | grep -Po '"tag_name":\s*"v\K[^"]*')

    if [[ -z "$version" ]]; then
        err "Could not determine latest nuclei version. Check /tmp/nuclei_version.log"
        warn "Falling back to 'go install' for nuclei (this may be slow)..."
        install_go_tool "nuclei" "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
        return
    fi

    local arch
    case "$(uname -m)" in
        x86_64)  arch="amd64" ;;
        aarch64) arch="arm64" ;;
        armv7l)  arch="arm" ;;
        *) err "Unsupported architecture $(uname -m) for nuclei binary release."; return 1 ;;
    esac

    local zip_url="https://github.com/projectdiscovery/nuclei/releases/download/v${version}/nuclei_${version}_linux_${arch}.zip"
    local tmp_zip="/tmp/nuclei_${version}.zip"
    local tmp_dir="/tmp/nuclei_extract_${version}"

    if ! wget -q "$zip_url" -O "$tmp_zip"; then
        err "Failed to download nuclei release zip from $zip_url"
        warn "Falling back to 'go install' for nuclei (this may be slow)..."
        install_go_tool "nuclei" "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
        return
    fi

    mkdir -p "$tmp_dir"
    if ! unzip -oq "$tmp_zip" -d "$tmp_dir"; then
        err "Failed to extract nuclei zip."
        return 1
    fi

    if sudo mv -f "$tmp_dir/nuclei" /usr/local/bin/nuclei && sudo chmod +x /usr/local/bin/nuclei; then
        ok "nuclei installed: $(command -v nuclei) ($(nuclei -version 2>&1 | head -n1))"
    else
        err "Failed to move nuclei binary into /usr/local/bin."
    fi

    rm -rf "$tmp_zip" "$tmp_dir"
}

install_nuclei_binary

# ---------- 4. Nuclei templates ----------
if command -v nuclei &>/dev/null; then
    info "Updating nuclei templates..."
    if nuclei -update-templates &>/tmp/nuclei_templates.log; then
        ok "Nuclei templates updated."
    else
        warn "Nuclei template update failed — check /tmp/nuclei_templates.log"
    fi
fi

# ---------- 5. SecLists wordlists ----------
info "Installing SecLists (wordlists for ffuf etc.)..."
if sudo apt install -y seclists 2>/dev/null; then
    ok "SecLists installed via apt at /usr/share/seclists/"
else
    warn "apt package 'seclists' unavailable — falling back to git clone."
    if [[ ! -d /usr/share/seclists ]]; then
        if sudo git clone --depth 1 https://github.com/danielmiessler/SecLists.git /usr/share/seclists 2>/tmp/seclists_clone.log; then
            ok "SecLists cloned to /usr/share/seclists/"
        else
            err "Failed to clone SecLists. Check /tmp/seclists_clone.log"
        fi
    else
        ok "SecLists directory already exists at /usr/share/seclists/"
    fi
fi

# ---------- 6. Summary ----------
echo
info "Verifying installed tools..."
for tool in subfinder httpx katana nuclei ffuf; do
    if command -v "$tool" &>/dev/null; then
        ok "$tool: OK ($(command -v "$tool"))"
    else
        err "$tool: NOT FOUND — open a new shell ('source ~/.bashrc') and re-check."
    fi
done

echo
ok "Setup complete. If any tool shows NOT FOUND, run: source ~/.bashrc"
ok "Then re-run this verification with: for t in subfinder httpx katana nuclei ffuf; do command -v \$t; done"

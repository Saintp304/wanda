#!/data/data/com.termux/files/usr/bin/bash
# install.sh — Wanda auto-installer. Runs on Termux, Linux, macOS.
set -e

# Colors
G="\033[92m"
Y="\033[93m"
R="\033[91m"
B="\033[1m"
N="\033[0m"

echo -e "${B}${G}"
echo "  ██     ██  █████  ███    ██ ██████   █████"
echo "  ██     ██ ██   ██ ████   ██ ██   ██ ██   ██"
echo "  ██  █  ██ ███████ ██ ██  ██ ██   ██ ███████"
echo "  ██ ███ ██ ██   ██ ██  ██ ██ ██   ██ ██   ██"
echo "   ███ ███  ██   ██ ██   ████ ██████  ██   ██"
echo -e "${N}${B}        installer — getting the bench ready${N}\n"

# Detect environment
detect_env() {
    if [ -d "/data/data/com.termux" ]; then
        echo "termux"
    elif [[ "$(uname)" == "Darwin" ]]; then
        echo "macos"
    elif [[ "$(uname)" == "Linux" ]]; then
        echo "linux"
    else
        echo "unknown"
    fi
}

ENV=$(detect_env)
echo -e "${Y}[*]${N} detected environment: ${B}${ENV}${N}"

# Find python
if command -v python3 >/dev/null 2>&1; then
    PYTHON=python3
elif command -v python >/dev/null 2>&1; then
    PYTHON=python
else
    echo -e "${R}[-]${N} python not found — installing..."
    if [ "$ENV" = "termux" ]; then
        pkg install -y python
    elif [ "$ENV" = "macos" ]; then
        if command -v brew >/dev/null 2>&1; then
            brew install python3
        else
            echo -e "${R}[-]${N} install brew first: /bin/bash -c \"\$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)\""
            exit 1
        fi
    else
        sudo apt-get update && sudo apt-get install -y python3 python3-pip
    fi
    PYTHON=python3
fi
echo -e "${G}[+]${N} python: $($PYTHON --version)"

# ─── System packages ────────────────────────────────────────────────
echo ""
echo -e "${B}[*] Installing system packages...${N}"

if [ "$ENV" = "termux" ]; then
    pkg update -y >/dev/null 2>&1 || true
    # core tools (optional — Wanda works without some of these, they add features)
    for pkg_name in git curl wget openssl-tool dnsutils whois nmap ping thc-hydra; do
        if ! pkg list-installed 2>/dev/null | grep -q "^${pkg_name}/"; then
            echo -e "${Y}[*]${N} installing ${pkg_name}..."
            pkg install -y "${pkg_name}" 2>/dev/null || echo -e "${R}[-]${N} ${pkg_name} unavailable — skipping"
        else
            echo -e "${G}[+]${N} ${pkg_name} already installed"
        fi
    done
    # note: some tools may not exist in termux (iputils — ping is in base)
    if ! command -v ping >/dev/null 2>&1; then
        pkg install -y inetutils 2>/dev/null || true
    fi

elif [ "$ENV" = "macos" ]; then
    if command -v brew >/dev/null 2>&1; then
        for pkg_name in git curl wget whois nmap hydra; do
            if ! brew list "${pkg_name}" >/dev/null 2>&1; then
                brew install "${pkg_name}" 2>/dev/null || true
            fi
        done
    fi

elif [ "$ENV" = "linux" ]; then
    if command -v apt-get >/dev/null 2>&1; then
        sudo apt-get update -qq
        sudo apt-get install -y --no-install-recommends \
            git curl wget dnsutils whois nmap hydra \
            python3 python3-pip 2>/dev/null || true
    elif command -v yum >/dev/null 2>&1; then
        sudo yum install -y git curl wget bind-utils whois nmap hydra python3 python3-pip 2>/dev/null || true
    fi
fi

# ─── Python packages ────────────────────────────────────────────────
echo ""
echo -e "${B}[*] Installing Python packages...${N}"

# core (required)
$PYTHON -m pip install --quiet --upgrade pip 2>/dev/null || true

CORE_PKGS=(
    "cmd2"
    "paramiko"
    "pymysql"
    "requests"
)

# optional (enhance features)
OPTIONAL_PKGS=(
    "pymongo"
    "psycopg2-binary"
    "ldap3"
    "impacket"
    "httpx"
    "h2"
)

for pkg in "${CORE_PKGS[@]}"; do
    echo -e "${Y}[*]${N} core: ${pkg}"
    $PYTHON -m pip install --quiet "$pkg" 2>/dev/null && \
        echo -e "${G}[+]${N} ${pkg} OK" || \
        echo -e "${R}[-]${N} ${pkg} FAILED"
done

for pkg in "${OPTIONAL_PKGS[@]}"; do
    echo -e "${Y}[*]${N} optional: ${pkg}"
    $PYTHON -m pip install --quiet "$pkg" 2>/dev/null && \
        echo -e "${G}[+]${N} ${pkg} OK" || \
        echo -e "${R}[-]${N} ${pkg} FAILED (non-critical)"
done

# ─── Verify Wanda loads ─────────────────────────────────────────────
echo ""
echo -e "${B}[*] Verifying Wanda loads...${N}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [ ! -f "wanda.py" ]; then
    echo -e "${R}[-]${N} wanda.py not found in $(pwd)"
    echo -e "${Y}[*]${N} make sure you're running install.sh from the Wanda directory"
    exit 1
fi

$PYTHON -c "import ast; ast.parse(open('wanda.py').read())" 2>&1 && \
    echo -e "${G}[+]${N} wanda.py syntax OK" || \
    echo -e "${R}[-]${N} wanda.py syntax ERROR"

# count modules
mod_count=$($PYTHON -c "
import os
print(len([f for f in os.listdir('modules') if f.endswith('.py') and not f.startswith('_')]))
" 2>/dev/null || echo "0")
echo -e "${G}[+]${N} modules found: ${B}${mod_count}${N}"

# ─── Done ───────────────────────────────────────────────────────────
echo ""
echo -e "${B}${G}══════════════════════════════════════════${N}"
echo -e "${B}${G}  Wanda is ready${N}"
echo -e "${B}${G}══════════════════════════════════════════${N}"
echo ""
echo -e "  Launch:   ${B}$PYTHON wanda.py${N}"
echo -e "  Guide:    ${B}wanda> guide${N}"
echo -e "  Menu:     ${B}wanda> menu${N}"
echo ""
echo -e "${Y}First steps:${N}"
echo -e "  1. $PYTHON wanda.py"
echo -e "  2. workspace mytarget"
echo -e "  3. scope add target.com"
echo -e "  4. menu  → pick category → pick module → type target"
echo ""
echo -e "${R}Use only on targets you're authorized to test.${N}"

#!/usr/bin/env bash
set -e

CYAN='\033[1;36m'
GREEN='\033[1;32m'
AMBER='\033[1;33m'
RESET='\033[0m'

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo -e "${CYAN}"
echo "  ╔══════════════════════════════════════════════╗"
echo "  ║     SNIScanX v3.0.0 SUPREME EDITION          ║"
echo "  ║     by Akash Dehariya • Zero-Bloat Setup     ║"
echo "  ╚══════════════════════════════════════════════╝"
echo -e "${RESET}"

# Check python3
if ! command -v python3 >/dev/null 2>&1; then
  echo -e "${AMBER}[!] python3 not found.${RESET}"
  if [ -n "$TERMUX_VERSION" ] || [ -d "/data/data/com.termux/files/usr" ]; then
    echo -e "${CYAN}[*] Run: pkg update && pkg install -y python git${RESET}"
  else
    echo -e "${CYAN}[*] Please install python3 and git, then re-run install.sh${RESET}"
  fi
  exit 1
fi

chmod +x "$REPO_DIR/sniscanx.py" "$REPO_DIR/install.sh"

# Install global `sniscanx` launcher
if [ -n "$PREFIX" ] && [ -d "$PREFIX/bin" ]; then
  BIN_DIR="$PREFIX/bin"
elif [ -d "/data/data/com.termux/files/usr/bin" ]; then
  BIN_DIR="/data/data/com.termux/files/usr/bin"
else
  BIN_DIR="$HOME/.local/bin"
  mkdir -p "$BIN_DIR"
fi

LAUNCHER="$BIN_DIR/sniscanx"
cat > "$LAUNCHER" <<EOF
#!/usr/bin/env bash
exec python3 "$REPO_DIR/sniscanx.py" "\$@"
EOF
chmod +x "$LAUNCHER"

echo -e "${GREEN}[✓] Installed global command:${RESET} sniscanx ($LAUNCHER)"
echo -e "${GREEN}[✓] Zero extra pip packages required! Pure Python asyncio engine.${RESET}"
echo ""
echo -e "  ${CYAN}Start menu  :${RESET} sniscanx"
echo -e "  ${CYAN}Update tool :${RESET} sniscanx --update"
echo -e "  ${CYAN}Website     :${RESET} https://akashdehariya.github.io/Akash-Dehariya/"
echo -e "  ${CYAN}Telegram    :${RESET} https://t.me/Starrrr_Link (@Starrrr_Link)"
echo ""
echo -e "${GREEN}Launching SNIScanX...${RESET}"
sleep 1
exec python3 "$REPO_DIR/sniscanx.py"

#!/data/data/com.termux/files/usr/bin/bash
# ==============================================================================
# Boki Cloud — One-Command Android Installer (Termux — Zero Root Required!)
# Provides:
#   1. Local Encrypted MTProto Engine (127.0.0.1:18946)
#   2. Local SAF WebDAV Server (127.0.0.1:18980) for Android File Managers
#   3. Shared Storage Sync (/sdcard/Boki-Cloud) for Obsidian Android + Widget
# Usage (in Termux):
#   curl -fsSL https://raw.githubusercontent.com/bis3946/boki-cloud/main/install/android-termux.sh | bash
# ==============================================================================
set -euo pipefail

REPO_URL="${BOKI_REPO_URL:-https://github.com/bis3946/boki-cloud.git}"
INSTALL_DIR="$HOME/.local/share/boki-cloud"
BIN_DIR="${PREFIX:-/data/data/com.termux/files/usr}/bin"

echo "==> [1/6] Installing Termux native packages (prebuilt python-cryptography, rclone, git)..."
pkg update -y
pkg install -y python python-cryptography rclone git curl

if [[ ! -d "$HOME/storage/shared" ]]; then
  echo "==> Granting shared storage access so Obsidian Android can open Boki-Cloud-Knowledge-Base..."
  termux-setup-storage || true
  sleep 2
fi

echo "==> [2/6] Cloning Boki Cloud repository & verifying SHA256SUMS..."
if [[ -d "$INSTALL_DIR/.git" ]]; then
  git -C "$INSTALL_DIR" pull --ff-only
else
  mkdir -p "$(dirname "$INSTALL_DIR")"
  git clone "$REPO_URL" "$INSTALL_DIR"
fi

if [[ -f "$INSTALL_DIR/SHA256SUMS" ]]; then
  (cd "$INSTALL_DIR" && sha256sum -c SHA256SUMS --quiet)
  echo "Verified repository SHA256SUMS integrity!"
fi

echo "==> [3/6] Creating Python venv (inheriting fast prebuilt Termux cryptography)..."
python3 -m venv --system-site-packages "$INSTALL_DIR/.venv"
"$INSTALL_DIR/.venv/bin/pip" install --no-deps --upgrade telethon aiohttp qrcode pyaes rsa pyasn1 multidict yarl aiosignal frozenlist attrs propcache idna aiohappyeyeballs || \
  "$INSTALL_DIR/.venv/bin/pip" install telethon aiohttp qrcode

chmod +x "$INSTALL_DIR/boki-cloud" "$INSTALL_DIR/boki_cloud_engine.py" "$INSTALL_DIR/boki_cloud_cli.py"
ln -sfn "$INSTALL_DIR/boki-cloud" "$BIN_DIR/boki-cloud"

echo "==> [4/6] Initializing Sovereign Vault..."
boki-cloud init

echo "==> [5/6] Creating Termux:Boot & Termux:Widget 1-Tap Shortcuts..."
mkdir -p "$HOME/.termux/boot" "$HOME/.shortcuts"
chmod 700 "$HOME/.shortcuts"

cat > "$HOME/.termux/boot/start-boki-cloud.sh" <<'EOF'
#!/data/data/com.termux/files/usr/bin/sh
termux-wake-lock 2>/dev/null || true
nohup boki-cloud serve > "$HOME/.boki-cloud-engine.log" 2>&1 &
sleep 2
nohup boki-cloud android-serve > "$HOME/.boki-cloud-saf.log" 2>&1 &
EOF
chmod +x "$HOME/.termux/boot/start-boki-cloud.sh"

cat > "$HOME/.shortcuts/Boki-Cloud-Sync" <<'EOF'
#!/data/data/com.termux/files/usr/bin/bash
pgrep -f "boki_cloud_cli.py serve" >/dev/null || (nohup boki-cloud serve > "$HOME/.boki-cloud-engine.log" 2>&1 & sleep 2)
boki-cloud sync
read -rp "Sync complete! Press Enter to close..."
EOF
chmod 700 "$HOME/.shortcuts/Boki-Cloud-Sync"

echo "==> [6/6] Starting Boki Cloud Background Daemons..."
pgrep -f "boki_cloud_cli.py serve" >/dev/null || (nohup boki-cloud serve > "$HOME/.boki-cloud-engine.log" 2>&1 &)
sleep 2
pgrep -f "boki_cloud_cli.py android-serve" >/dev/null || (nohup boki-cloud android-serve > "$HOME/.boki-cloud-saf.log" 2>&1 &)

echo ""
echo "======================================================================"
echo "  Boki Cloud Installed on Android (Termux)!"
echo "  1. Join existing vault: boki-cloud join ~/storage/downloads/boki-cloud-recovery-kit.enc --phone"
echo "     (or create new:      boki-cloud auth-phone)"
echo "  2. Sync Knowledge Base to /sdcard/Boki-Cloud for Obsidian Android:"
echo "     boki-cloud sync"
echo "  3. Live Streaming Drive in Android Files (Material Files / Owlfiles):"
echo "     Add WebDAV -> http://127.0.0.1:18980"
echo "======================================================================"

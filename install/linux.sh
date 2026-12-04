#!/usr/bin/env bash
# ==============================================================================
# Boki Cloud — One-Command Linux Installer (Ubuntu / Debian / Fedora / Arch)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/bis3946/boki-cloud/main/install/linux.sh | bash
# ==============================================================================
set -euo pipefail

REPO_URL="${BOKI_REPO_URL:-https://github.com/bis3946/boki-cloud.git}"
INSTALL_DIR="${BOKI_INSTALL_DIR:-$HOME/.local/share/boki-cloud}"
BIN_DIR="$HOME/.local/bin"

echo "==> [1/6] Checking system packages (python3, fuse3, git, curl, unzip)..."
need_pkgs=()
command -v python3 >/dev/null 2>&1 || need_pkgs+=("python3")
command -v git >/dev/null 2>&1 || need_pkgs+=("git")
command -v curl >/dev/null 2>&1 || need_pkgs+=("curl")
command -v unzip >/dev/null 2>&1 || need_pkgs+=("unzip")
if ! command -v fusermount3 >/dev/null 2>&1 && ! command -v fusermount >/dev/null 2>&1; then
  need_pkgs+=("fuse3")
fi

if (( ${#need_pkgs[@]} > 0 )); then
  echo "Installing missing packages: ${need_pkgs[*]}"
  if command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update -qq && sudo apt-get install -y "${need_pkgs[@]}" python3-venv
  elif command -v dnf >/dev/null 2>&1; then
    sudo dnf install -y "${need_pkgs[@]}"
  elif command -v pacman >/dev/null 2>&1; then
    sudo pacman -Sy --noconfirm "${need_pkgs[@]}"
  else
    echo "Please install manually: ${need_pkgs[*]}" >&2
    exit 1
  fi
fi

mkdir -p "$BIN_DIR"

echo "==> [2/6] Checking rclone (with SHA-256 checksum verification)..."
if ! command -v rclone >/dev/null 2>&1 && [[ ! -x "$BIN_DIR/rclone" ]]; then
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) rc_arch="amd64" ;;
    aarch64|arm64) rc_arch="arm64" ;;
    *) echo "Unsupported CPU architecture for auto-rclone: $arch" >&2; exit 1 ;;
  esac
  RCLONE_VERSION="${BOKI_RCLONE_VERSION:-current}"
  rc_zip="rclone-${RCLONE_VERSION}-linux-${rc_arch}.zip"
  if [[ "$RCLONE_VERSION" == "current" ]]; then
    rc_base="https://downloads.rclone.org"
  else
    rc_base="https://downloads.rclone.org/${RCLONE_VERSION}"
  fi

  tmp_rc="$(mktemp -d)"
  trap 'rm -rf "$tmp_rc"' EXIT
  curl -fsSL "${rc_base}/${rc_zip}" -o "$tmp_rc/${rc_zip}"
  curl -fsSL "${rc_base}/SHA256SUMS" -o "$tmp_rc/SHA256SUMS"
  (
    cd "$tmp_rc"
    grep "  ${rc_zip}\$" SHA256SUMS | sha256sum -c -
  )
  unzip -q "$tmp_rc/${rc_zip}" -d "$tmp_rc"
  cp "$tmp_rc"/rclone-*-linux-*/rclone "$BIN_DIR/rclone"
  chmod +x "$BIN_DIR/rclone"
  rm -rf "$tmp_rc"
  trap - EXIT
  echo "Verified & installed rclone -> $BIN_DIR/rclone"
fi

echo "==> [3/6] Fetching Boki Cloud repository & verifying SHA256SUMS..."
if [[ -f "./boki_cloud_engine.py" && -f "./boki_cloud_cli.py" ]]; then
  INSTALL_DIR="$(pwd)"
  echo "Using existing local checkout at $INSTALL_DIR"
elif [[ -d "$INSTALL_DIR/.git" ]]; then
  git -C "$INSTALL_DIR" pull --ff-only
else
  mkdir -p "$(dirname "$INSTALL_DIR")"
  git clone "$REPO_URL" "$INSTALL_DIR"
fi

if [[ -f "$INSTALL_DIR/SHA256SUMS" ]]; then
  (cd "$INSTALL_DIR" && sha256sum -c SHA256SUMS --quiet)
  echo "Verified repository SHA256SUMS integrity!"
fi

echo "==> [4/6] Creating isolated Python virtual environment & installing crypto dependencies..."
if command -v uv >/dev/null 2>&1 || [[ -x "$BIN_DIR/uv" ]]; then
  UV_BIN="$(command -v uv || echo "$BIN_DIR/uv")"
  "$UV_BIN" venv "$INSTALL_DIR/.venv" --python python3
  "$UV_BIN" pip install --python "$INSTALL_DIR/.venv/bin/python" -r "$INSTALL_DIR/requirements.txt"
else
  python3 -m venv "$INSTALL_DIR/.venv"
  "$INSTALL_DIR/.venv/bin/pip" install --upgrade pip -q
  "$INSTALL_DIR/.venv/bin/pip" install -r "$INSTALL_DIR/requirements.txt"
fi

chmod +x "$INSTALL_DIR/boki-cloud" "$INSTALL_DIR/boki_cloud_engine.py" "$INSTALL_DIR/boki_cloud_cli.py"
ln -sfn "$INSTALL_DIR/boki-cloud" "$BIN_DIR/boki-cloud"

for rc_file in "$HOME/.bashrc" "$HOME/.zshrc"; do
  if [[ -f "$rc_file" ]] && ! grep -q '.local/bin' "$rc_file" 2>/dev/null; then
    echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$rc_file"
  fi
done

echo "==> [5/6] Initializing Sovereign Vault & Virtual SSD..."
"$BIN_DIR/boki-cloud" init

echo "==> [6/6] Configuring systemd --user auto-mount services..."
SYS_USER_DIR="$HOME/.config/systemd/user"
mkdir -p "$SYS_USER_DIR"

if [[ ! -f "$SYS_USER_DIR/nun-boki-cloud-engine.service" ]]; then
  FUSER_BIN="$(command -v fusermount3 || command -v fusermount)"
  cat > "$SYS_USER_DIR/boki-cloud-engine.service" <<EOF
[Unit]
Description=Boki Cloud Sovereign Encrypted MTProto & Loopback WebDAV Engine
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=$BIN_DIR/boki-cloud init
ExecStart=$BIN_DIR/boki-cloud serve
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes

[Install]
WantedBy=default.target
EOF

  cat > "$SYS_USER_DIR/boki-cloud-mount.service" <<EOF
[Unit]
Description=Boki Cloud Encrypted Virtual SSD FUSE Mount ($HOME/Boki-Cloud)
After=boki-cloud-engine.service
Requires=boki-cloud-engine.service

[Service]
Type=simple
ExecStartPre=/bin/mkdir -p $HOME/Boki-Cloud
ExecStartPre=-$FUSER_BIN -uz $HOME/Boki-Cloud
ExecStart=$BIN_DIR/boki-cloud mount-fg
ExecStartPost=$BIN_DIR/boki-cloud seed-kb
ExecStop=$FUSER_BIN -uz $HOME/Boki-Cloud
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
EOF

  systemctl --user daemon-reload
  systemctl --user enable --now boki-cloud-engine.service boki-cloud-mount.service
fi

echo ""
echo "======================================================================"
echo "  Boki Cloud Sovereign Virtual SSD (1.0 PB) Installed & Mounted!"
echo "  Mount Point    : $HOME/Boki-Cloud"
echo "  Knowledge Base : $HOME/Boki-Cloud/Boki-Cloud-Knowledge-Base"
echo "----------------------------------------------------------------------"
echo "  NEXT STEP (New Vault):"
echo "    boki-cloud auth-qr && boki-cloud escrow-keys"
echo ""
echo "  OR JOIN YOUR EXISTING VAULT FROM ANOTHER MACHINE:"
echo "    boki-cloud join /path/to/boki-cloud-recovery-kit.enc"
echo "======================================================================"

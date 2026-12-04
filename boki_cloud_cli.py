#!/usr/bin/env python3
"""
Boki Cloud — Universal Cross-Platform CLI Orchestrator
Supports: Linux (FUSE SSD), Windows 10/11 (WinFsp Virtual SSD Drive), Android (Termux SAF WebDAV + Sync)
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

THIS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(THIS_DIR))

from boki_cloud_engine import (  # noqa: E402
    VAULT_ROOT,
    ensure_secure_dirs,
    load_or_create_master_key,
    load_or_create_secrets,
    main as engine_main,
    secure_chmod,
)


def is_android() -> bool:
    prefix = os.environ.get("PREFIX", "")
    return "com.termux" in prefix or Path("/system/build.prop").exists()


def is_windows() -> bool:
    return os.name == "nt"


def find_rclone() -> str:
    candidates = [
        os.environ.get("RCLONE_BIN", ""),
        str(Path.home() / ".local" / "bin" / ("rclone.exe" if is_windows() else "rclone")),
    ]
    if is_windows():
        local_app = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
        candidates.append(str(local_app / "BokiCloud" / "bin" / "rclone.exe"))
        candidates.append(str(local_app / "Microsoft" / "WinGet" / "Links" / "rclone.exe"))
    for c in candidates:
        if c and Path(c).is_file():
            return c
    which = shutil.which("rclone")
    if which:
        return which
    raise FileNotFoundError("rclone binary not found. Run the platform installer in install/ first.")


def default_mount_point() -> str:
    env_mp = os.environ.get("BOKI_MOUNT_POINT")
    if env_mp:
        return env_mp
    if is_windows():
        # Pick B: (Boki Cloud) if free, else T:, else Z:
        for letter in ("B", "T", "Z", "X"):
            if not Path(f"{letter}:\\").exists():
                return f"{letter}:"
        return "B:"
    if is_android():
        shared = Path.home() / "storage" / "shared" / "Boki-Cloud"
        if shared.parent.exists():
            return str(shared)
        return str(Path.home() / "Boki-Cloud")
    return str(Path.home() / "Boki-Cloud")


def build_rclone_conf(force_rebuild: bool = False) -> Path:
    ensure_secure_dirs()
    load_or_create_master_key()
    secrets_cfg = load_or_create_secrets()
    rclone_bin = find_rclone()
    rclone_conf = VAULT_ROOT / "rclone-boki.conf"
    crypt_keys_path = VAULT_ROOT / "crypt_keys.json"

    if rclone_conf.exists() and crypt_keys_path.exists() and not force_rebuild:
        return rclone_conf

    if crypt_keys_path.exists():
        ck = json.loads(crypt_keys_path.read_text())
        crypt_pw1 = ck["rclone_crypt_password"]
        crypt_pw2 = ck["rclone_crypt_salt"]
    else:
        crypt_pw1 = secrets.token_urlsafe(48)
        crypt_pw2 = secrets.token_urlsafe(48)
        crypt_keys_path.write_text(
            json.dumps({"rclone_crypt_password": crypt_pw1, "rclone_crypt_salt": crypt_pw2}, indent=2) + "\n"
        )
        secure_chmod(crypt_keys_path, 0o600)

    def obscure(val: str) -> str:
        res = subprocess.run([rclone_bin, "obscure", val], capture_output=True, text=True, check=True)
        return res.stdout.strip()

    obs_dav = obscure(secrets_cfg["webdav_pass"])
    obs_pw1 = obscure(crypt_pw1)
    obs_pw2 = obscure(crypt_pw2)
    dav_host = secrets_cfg.get("webdav_host", "127.0.0.1")
    dav_port = int(secrets_cfg.get("webdav_port", 18946))
    dav_user = secrets_cfg["webdav_user"]

    conf_text = (
        f"[boki-raw]\n"
        f"type = webdav\n"
        f"url = http://{dav_host}:{dav_port}\n"
        f"vendor = owncloud\n"
        f"user = {dav_user}\n"
        f"pass = {obs_dav}\n\n"
        f"[boki-ssd]\n"
        f"type = crypt\n"
        f"remote = boki-raw:/vault\n"
        f"filename_encryption = standard\n"
        f"directory_name_encryption = true\n"
        f"password = {obs_pw1}\n"
        f"password2 = {obs_pw2}\n"
    )
    rclone_conf.write_text(conf_text)
    secure_chmod(rclone_conf, 0o600)
    return rclone_conf


def integrate_os_ssd(mount_point: str) -> None:
    home = Path.home()
    if is_windows():
        return
    mp = Path(mount_point)
    mp.mkdir(parents=True, exist_ok=True)
    if is_android():
        return

    # Linux desktop SSD sidebar & icon integration
    gtk_bm = home / ".config" / "gtk-3.0" / "bookmarks"
    try:
        gtk_bm.parent.mkdir(parents=True, exist_ok=True)
        uri = f"file://{mp}"
        existing = gtk_bm.read_text() if gtk_bm.exists() else ""
        if uri not in existing:
            with open(gtk_bm, "a") as f:
                f.write(f"{uri} Boki Cloud (SSD)\n")
    except OSError:
        pass

    if shutil.which("gio"):
        subprocess.run(
            ["gio", "set", str(mp), "metadata::custom-icon-name", "drive-harddisk-solidstate"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    desktop = home / "Desktop"
    if desktop.is_dir() and os.access(desktop, os.W_OK):
        launcher = desktop / "Boki-Cloud-SSD.desktop"
        launcher.write_text(
            "[Desktop Entry]\n"
            "Version=1.0\n"
            "Type=Application\n"
            "Name=Boki Cloud (Encrypted SSD)\n"
            "Comment=Sovereign Zero-Knowledge Virtual SSD & Knowledge Base\n"
            f"Exec=xdg-open {mp}\n"
            "Icon=drive-harddisk-solidstate\n"
            "Terminal=false\n"
            "Categories=System;FileTools;\n"
        )
        secure_chmod(launcher, 0o755)

    nun_mnt = home / "NuN" / "mnt"
    if nun_mnt.is_dir():
        alias = nun_mnt / "boki-cloud"
        try:
            if alias.is_symlink() or alias.exists():
                alias.unlink()
            alias.symlink_to(mp)
        except OSError:
            pass


def is_mounted(mount_point: str) -> bool:
    if is_windows():
        return Path(mount_point + "\\").exists()
    if shutil.which("findmnt"):
        r = subprocess.run(["findmnt", "-n", mount_point], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return r.returncode == 0
    return os.path.ismount(mount_point)


def register_obsidian_vault(kb_dir: Path) -> None:
    if is_windows():
        obs_cfg = Path(os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming"))) / "obsidian" / "obsidian.json"
    elif sys.platform == "darwin":
        obs_cfg = Path.home() / "Library" / "Application Support" / "obsidian" / "obsidian.json"
    else:
        obs_cfg = Path.home() / ".config" / "obsidian" / "obsidian.json"

    try:
        obs_cfg.parent.mkdir(parents=True, exist_ok=True)
        data = {"vaults": {}}
        if obs_cfg.exists():
            data = json.loads(obs_cfg.read_text())
        vaults = data.setdefault("vaults", {})
        kb_str = str(kb_dir)
        if not any(v.get("path") == kb_str for v in vaults.values()):
            vid = hashlib.sha256(kb_str.encode("utf-8")).hexdigest()[:16]
            vaults[vid] = {"path": kb_str, "ts": int(time.time() * 1000), "open": False}
            obs_cfg.write_text(json.dumps(data))
    except Exception:
        pass


def seed_knowledge_base(mount_point: str) -> int:
    for _ in range(30):
        if is_mounted(mount_point) or is_android():
            break
        time.sleep(0.5)

    if not is_mounted(mount_point) and not is_android():
        print(f"[boki-cloud] WARNING: {mount_point} not mounted yet; skipping KB seed.", file=sys.stderr)
        return 1

    mp_path = Path(mount_point + ("\\" if is_windows() and mount_point.endswith(":") else ""))
    kb_dir = mp_path / "Boki-Cloud-Knowledge-Base"
    for sub in (
        ".obsidian",
        "00-Inbox",
        "10-Knowledge-Core",
        "20-Research",
        "30-Projects",
        "40-Encrypted-Media",
        "90-Architecture",
    ):
        (kb_dir / sub).mkdir(parents=True, exist_ok=True)

    welcome = kb_dir / "00-Inbox" / "WELCOME-BOKI-CLOUD.md"
    if not welcome.exists():
        welcome.write_text(
            "# Boki Cloud — Sovereign Virtual SSD & Separate Knowledge Base\n\n"
            "Welcome to **Boki Cloud**!\n\n"
            "## Sovereign Zero-Third-Party Security Architecture\n"
            "- **No Third-Party Apps or Proxies:** Connects directly from your device to official Telegram MTProto servers.\n"
            "- **Double Authenticated Zero-Knowledge Encryption:**\n"
            "  1. **Layer 1 (`rclone crypt`):** `XSalsa20-Poly1305` authenticated encryption of every file and folder/file name.\n"
            "  2. **Layer 2 (`BOKI1` Sovereign Envelope):** `AES-256-GCM` 4 MiB random-access frames + `SHA-256` chunk verification.\n"
            "- **Self-Healing Cloud Index:** Encrypted filesystem index pinned automatically inside your private `Boki Cloud` channel.\n\n"
            "## Quick Commands\n"
            "- `boki-cloud status`\n"
            "- `boki-cloud auth-qr`\n"
            "- `boki-cloud escrow-keys`\n"
            "- `boki-cloud join <boki-cloud-recovery-kit.enc>`\n",
            encoding="utf-8",
        )

    app_json = kb_dir / ".obsidian" / "app.json"
    if not app_json.exists():
        app_json.write_text('{"alwaysUpdateLinks": true, "promptDelete": true}\n', encoding="utf-8")

    if not is_windows() and not is_android():
        home = Path.home()
        if (home / "NuN").is_dir():
            for link_p in (home / "NuN" / "knowledge-bases" / "Boki-Cloud", home / "NuN" / "obsidian" / "Boki-Cloud-Vault"):
                try:
                    link_p.parent.mkdir(parents=True, exist_ok=True)
                    if link_p.is_symlink() or link_p.exists():
                        link_p.unlink()
                    link_p.symlink_to(kb_dir)
                except OSError:
                    pass

    register_obsidian_vault(kb_dir)
    print(f"[boki-cloud] Separate Knowledge Base ready at {kb_dir}")
    return 0


def stop_linux_engine_if_running() -> bool:
    if not is_windows() and not is_android() and shutil.which("systemctl"):
        for svc in ("nun-boki-cloud-engine.service", "boki-cloud-engine.service"):
            r = subprocess.run(["systemctl", "--user", "is-active", "--quiet", svc])
            if r.returncode == 0:
                subprocess.run(["systemctl", "--user", "stop", svc], check=False)
                return True
    return False


def restart_linux_services() -> None:
    if not is_windows() and not is_android() and shutil.which("systemctl"):
        for prefix in ("nun-boki-cloud", "boki-cloud"):
            unit = Path.home() / ".config" / "systemd" / "user" / f"{prefix}-engine.service"
            if unit.exists():
                subprocess.run(["systemctl", "--user", "start", f"{prefix}-engine.service"], check=False)
                subprocess.run(["systemctl", "--user", "start", f"{prefix}-mount.service"], check=False)


def run_cli(argv: list[str]) -> int:
    cmd = argv[0] if argv else "status"
    rest = argv[1:]
    mp = default_mount_point()

    if cmd == "init":
        conf = build_rclone_conf(force_rebuild=False)
        vfs_cache = VAULT_ROOT / "vfs-cache"
        vfs_cache.mkdir(parents=True, exist_ok=True)
        secure_chmod(vfs_cache, 0o700)
        integrate_os_ssd(mp)
        print(f"[boki-cloud] Initialized vault={VAULT_ROOT} config={conf} mount={mp}")
        return 0

    if cmd == "seed-kb":
        return seed_knowledge_base(mp)

    if cmd == "mount-fg":
        conf = build_rclone_conf(force_rebuild=False)
        vfs_cache = VAULT_ROOT / "vfs-cache"
        vfs_cache.mkdir(parents=True, exist_ok=True)
        integrate_os_ssd(mp)
        rclone_bin = find_rclone()
        args = [
            rclone_bin,
            "mount",
            "boki-ssd:/",
            mp,
            "--config",
            str(conf),
            "--volname",
            "Boki Cloud",
            "--vfs-cache-mode",
            "full",
            "--cache-dir",
            str(vfs_cache),
            "--vfs-cache-max-size",
            os.environ.get("BOKI_CACHE_MAX", "10G"),
            "--vfs-cache-max-age",
            "72h",
            "--vfs-write-back",
            "3s",
            "--dir-cache-time",
            "5m",
            "--transfers",
            "2",
            "--tpslimit",
            "4",
        ] + rest
        os.execv(rclone_bin, args) if not is_windows() else sys.exit(subprocess.call(args))

    if cmd == "android-serve":
        # Non-rooted Android mode: exposes decrypted WebDAV on 127.0.0.1:18980 for SAF File Managers & syncs KB folder
        conf = build_rclone_conf(force_rebuild=False)
        rclone_bin = find_rclone()
        saf_port = os.environ.get("BOKI_ANDROID_PORT", "18980")
        print(f"[boki-cloud] Serving decrypted local SAF WebDAV on http://127.0.0.1:{saf_port} (localhost only)")
        args = [
            rclone_bin,
            "serve",
            "webdav",
            "boki-ssd:/",
            "--config",
            str(conf),
            "--addr",
            f"127.0.0.1:{saf_port}",
            "--vfs-cache-mode",
            "writes",
            "--cache-dir",
            str(VAULT_ROOT / "vfs-cache"),
        ] + rest
        return subprocess.call(args)

    if cmd == "sync":
        # Bidirectional or pull/push sync for non-rooted Android (/sdcard/Boki-Cloud <-> boki-ssd:/)
        conf = build_rclone_conf(force_rebuild=False)
        rclone_bin = find_rclone()
        target = Path(mp)
        target.mkdir(parents=True, exist_ok=True)
        seed_knowledge_base(mp)
        direction = rest[0] if rest else "bisync"
        if direction == "pull":
            return subprocess.call([rclone_bin, "copy", "boki-ssd:/", str(target), "--config", str(conf), "--transfers", "2", "-P"])
        if direction == "push":
            return subprocess.call([rclone_bin, "copy", str(target), "boki-ssd:/", "--config", str(conf), "--transfers", "2", "-P"])
        resync_flag = ["--resync"] if not (VAULT_ROOT / ".bisync_initialized").exists() else []
        rc = subprocess.call(
            [rclone_bin, "bisync", str(target), "boki-ssd:/", "--config", str(conf), "--transfers", "2", "--create-empty-src-dirs"]
            + resync_flag
        )
        if rc == 0:
            (VAULT_ROOT / ".bisync_initialized").touch()
        return rc

    if cmd == "join":
        if not rest:
            print("Usage: boki-cloud join <path-to-boki-cloud-recovery-kit.enc> [--phone]", file=sys.stderr)
            return 2
        kit_path = rest[0]
        use_phone = "--phone" in rest[1:]
        stop_linux_engine_if_running()
        rc = subprocess.call([sys.executable, str(THIS_DIR / "boki_cloud_engine.py"), "restore-keys", kit_path])
        if rc != 0:
            return rc
        # Rebuild rclone-boki.conf so local loopback WebDAV password matches this machine's secrets.json!
        build_rclone_conf(force_rebuild=True)
        auth_sub = "auth-phone" if use_phone else "auth-qr"
        rc = subprocess.call([sys.executable, str(THIS_DIR / "boki_cloud_engine.py"), auth_sub])
        restart_linux_services()
        return rc

    if cmd in ("auth-qr", "auth-phone", "recover-index", "merge-index"):
        stop_linux_engine_if_running()
        rc = subprocess.call([sys.executable, str(THIS_DIR / "boki_cloud_engine.py"), cmd] + rest)
        if cmd in ("recover-index", "merge-index"):
            build_rclone_conf(force_rebuild=True)
        restart_linux_services()
        return rc

    if cmd == "restore-keys":
        rc = subprocess.call([sys.executable, str(THIS_DIR / "boki_cloud_engine.py"), "restore-keys"] + rest)
        if rc == 0:
            build_rclone_conf(force_rebuild=True)
        return rc

    if cmd == "restore-split":
        rc = subprocess.call([sys.executable, str(THIS_DIR / "boki_cloud_engine.py"), "restore-split"] + rest)
        if rc == 0:
            build_rclone_conf(force_rebuild=True)
        return rc

    if cmd in ("serve", "escrow-keys", "escrow-split", "audit"):
        sys.argv = [sys.argv[0], cmd] + rest
        return engine_main()

    if cmd == "status":
        print("=== Boki Cloud Sovereign SSD Status ===")
        sys.argv = [sys.argv[0], "status"]
        engine_main()
        print("--- Mount & Filesystem ---")
        if is_mounted(mp):
            if shutil.which("df") and not is_windows():
                subprocess.call(["df", "-h", mp])
            else:
                usage = shutil.disk_usage(mp + ("\\" if is_windows() else ""))
                print(f"MOUNTED at {mp} — Total: {usage.total // (1024**4)} TiB, Free: {usage.free // (1024**4)} TiB")
        else:
            print(f"Mount target: {mp} (currently unmounted or Android sync mode)")
        kb_p = Path(mp + ("\\" if is_windows() and mp.endswith(":") else "")) / "Boki-Cloud-Knowledge-Base"
        print(f"--- Separate Knowledge Base ({kb_p}) ---")
        if kb_p.exists():
            for item in sorted(kb_p.iterdir()):
                print(" ", item.name)
        return 0

    print(
        "Usage: boki-cloud {init|join|seed-kb|serve|mount-fg|android-serve|sync|auth-qr|auth-phone|escrow-keys|escrow-split|restore-keys|restore-split|recover-index|merge-index|audit|status}",
        file=sys.stderr,
    )
    return 2


def main() -> int:
    return run_cli(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())

# Boki Cloud — Sovereign Zero-Knowledge Encrypted Virtual SSD & Knowledge Base

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)
[![Platforms](https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows%20%7C%20Android-success.svg)](#one-command-deployment)
[![Encryption](https://img.shields.io/badge/Crypto-XSalsa20--Poly1305%20%2B%20AES--256--GCM-purple.svg)](#cryptographic-security-architecture)

**Boki Cloud** turns your personal Telegram infrastructure into a **100% self-owned, zero-third-party, double-encrypted Virtual Solid-State Drive (`1.0 PB` logical volume)** and **isolated Knowledge Base** mounted natively on **Linux**, **Windows 10/11**, and **Android**.

Unlike closed-source virtual drive wrappers (such as *Xerife TeleDisco*) or hosted third-party bridges, **Boki Cloud**:
1. **Uses ZERO third-party servers, proxies, or closed-source binaries** — connects strictly from your machine directly to official Telegram MTProto Data Centers using your own personal `api_id` / `api_hash`.
2. **Enforces Double Zero-Knowledge Client-Side Encryption** — Telegram servers never see a single plaintext byte, file header, folder tree, or filename.
3. **Self-Heals Across Machines** — automatically compresses, encrypts (`AES-256-GCM`), and pins the filesystem metadata index inside your private **`Boki Cloud`** channel so any authorized device with your `boki-cloud-recovery-kit.enc` can mount or recover the entire drive in seconds.
4. **Provisions an Isolated Knowledge Base Ready for Obsidian & AI Agents** — pre-structured and auto-registered as a standalone vault (`Boki-Cloud-Knowledge-Base`).

---

## Why Boki Cloud Exists (Comparison vs. Third-Party Virtual Drives)

| Capability / Security Property | Closed-Source Telegram Drives (*TeleDisco*, etc.) | Standard Unencrypted MTProto Scripts | **Boki Cloud (Sovereign SSD)** |
| :--- | :--- | :--- | :--- |
| **Source Auditability** | Closed-source `.exe` (high session-hijack risk) | Open source | **100% Open Source, Auditable Python + Rclone** |
| **Third-Party Servers / API Keys** | Shared third-party credentials / servers | Varies | **None — 100% User-Owned `my.telegram.org` Keys** |
| **File Content Encryption** | None (Telegram holds server keys) | None | **Double AEAD (`XSalsa20-Poly1305` + `AES-256-GCM`)** |
| **Filename & Folder Tree Privacy** | Exposed in channel messages | Exposed | **Zero-Knowledge Encrypted Paths & Random `.blk` IDs** |
| **Random-Access Video / File Seeking** | Downloads full chunk first | Full download | **O(1) 4 MiB Framed AEAD Byte-Range Streaming** |
| **Index Loss Protection** | Local DB loss = total data loss | Fragile | **Self-Healing Encrypted Snapshot Pinned in Channel** |
| **Disaster-Recovery Key Escrow** | None | Manual | **Built-in `Scrypt + AES-256-GCM` Recovery Kit (`.enc`)** |
| **Cross-Platform Support** | Windows only | Linux CLI only | **Linux FUSE SSD + Windows WinFsp (`B:\`) + Android** |

---

## System & Cryptographic Security Architecture

```mermaid
flowchart TD
    A["OS Apps / File Explorer / Obsidian Knowledge Base"] -->|"POSIX FUSE (Linux) / WinFsp B:\ (Windows) / SAF WebDAV (Android)"| B["rclone mount + Local Hot SSD VFS Cache (10 GB Cap)"]
    B -->|"Layer 1 Crypto: XSalsa20-Poly1305 (File Contents + Directory/File Names)"| C["Loopback WebDAV Server (127.0.0.1:18946 + 256-bit Basic Auth)"]
    C -->|"Layer 2 Crypto: BOKI1 Sovereign Envelope (AES-256-GCM 4 MiB Frames + SHA-256)"| D["Auto-Chunker (64 MiB Blocks) + Adaptive FloodWait Shield"]
    D -->|"Direct First-Party MTProto (TLS / TCP Full)"| E["Private Telegram Channel 'Boki Cloud' (inside Chat Folder 'Boki Cloud')"]
    D -->|"AES-256-GCM Encrypted zlib Snapshot"| F["Pinned Message: BOKI_INDEX_SNAPSHOT_V1 (Self-Healing Cloud Index)"]
```

### Defense-in-Depth Cryptography
1. **Layer 1 — `rclone crypt` (`XSalsa20 + Poly1305`):**
   Encrypts every file stream and obfuscates every filename and directory name using two independent 384-bit CSPRNG secrets (`crypt_keys.json`).
2. **Layer 2 — `BOKI1` Sovereign Chunk Envelope (`AES-256-GCM` + `SHA-256`):**
   Splits incoming ciphertext into `64 MiB` cloud blocks composed of `4 MiB` independently authenticated `AES-256-GCM` frames (`nonce(12B) || ciphertext || tag(16B)` bound to `uint64` frame index AAD). This allows instant `HTTP 206 Partial Content` random-access seeking inside multi-gigabyte files while mathematically rejecting any tampered chunk (`InvalidTag` + `SHA-256` verification).
3. **Key Escrow (`BOKIKE1` — `Scrypt` + `AES-256-GCM`):**
   `boki-cloud escrow-keys` derives a 256-bit key-encryption key via `Scrypt` (`N=32768, r=8, p=1`) from your passphrase to wrap `master.key` and `crypt_keys.json` into a portable `boki-cloud-recovery-kit.enc`.

---

## One-Command Deployment

### 1. Linux (Ubuntu, Debian, Fedora, Arch)
Installs dependencies (`fuse3`, `rclone` verified via official `SHA256SUMS`, isolated `.venv`), verifies `SHA256SUMS`, mounts **`~/Boki-Cloud`** (`1.0 PB` Virtual SSD) in your desktop file manager sidebar, registers `systemd --user` auto-start services, and creates `Boki-Cloud-Knowledge-Base`:

**Recommended (Verify-Before-Execute):**
```bash
git clone https://github.com/bis3946/boki-cloud.git
cd boki-cloud
sha256sum -c SHA256SUMS
bash install/linux.sh
```

**Quick Install:**
```bash
curl -fsSL https://raw.githubusercontent.com/bis3946/boki-cloud/main/install/linux.sh | bash
```

### 2. Windows 10 / 11 (PowerShell)
Installs `Git`, `Python 3.12`, `WinFsp`, and `Rclone` via `winget`, verifies repository `SHA256SUMS` via `Get-FileHash`, locks `%LOCALAPPDATA%\BokiCloud\vault` NTFS ACLs to your Windows user, registers startup auto-mount, and mounts **`B:\` (`Boki Cloud`, `1.0 PB` Virtual SSD)** directly under **This PC -> Devices and drives**:

**Recommended (Verify-Before-Execute):**
```powershell
git clone https://github.com/bis3946/boki-cloud.git
cd boki-cloud
powershell -ExecutionPolicy Bypass -File install\windows.ps1
```

**Quick Install:**
```powershell
irm https://raw.githubusercontent.com/bis3946/boki-cloud/main/install/windows.ps1 | iex
```

### 3. Android — Standalone Native `.apk` (v2.0) OR 1-Command Termux CLI

#### Option A: Standalone Native Android App (`.apk` — Zero Termux, Zero Root!)
Download **`boki-cloud-v2.0.0-android.apk`** from [**GitHub Releases**](https://github.com/bis3946/boki-cloud/releases) and install it on your Android phone:
* **Native Android Virtual SSD (`BokiDocumentsProvider` SAF):** Automatically mounts **`Boki Cloud (1.0 PB SSD)`** directly inside Android's built-in **Files** app, **Obsidian**, gallery, and document pickers.
* **Android Hardware Keystore + Biometric Unlock:** Import your `boki-cloud-recovery-kit.enc` once, enter your passphrase, and seal your zero-knowledge keys inside Android's hardware-backed Keystore behind fingerprint/PIN lock.
* **100% Byte-for-Byte Wire Compatible:** Implements full `BOKIKE1` (`Scrypt`), `BOKI1` (`AES-256-GCM`), `RCLONE\x00\x00` (`XSalsa20-Poly1305`), and `AES-256-EME` filename encryption natively on Android, with both **Direct Telegram Cloud Sync** (works even when your PC is powered OFF) and **Sovereign Mesh Node Sync**.

#### Option B: Android Termux CLI (1 Command — Zero Root Required!)
Installs Termux prebuilt `python-cryptography` + `rclone`, configures **Termux:Boot** + a 1-tap **Termux:Widget** home-screen sync button, exposes a localhost SAF WebDAV server (`127.0.0.1:18980`) for Android file managers (*Material Files*, *Owlfiles*), and syncs `/sdcard/Boki-Cloud/Boki-Cloud-Knowledge-Base` for **Obsidian Android**:

```bash
curl -fsSL https://raw.githubusercontent.com/bis3946/boki-cloud/main/install/android-termux.sh | bash
```

---

## Quick Start: Creating a New Vault vs. Joining an Existing Vault

### Prerequisite: Get Your Own Personal Telegram API Keys (Once)
To guarantee **zero third-party intermediaries**, create your own personal App ID in 30 seconds:
1. Log in at **[https://my.telegram.org](https://my.telegram.org)** -> **API development tools**.
2. Copy your **`App api_id`** and **`App api_hash`** *(keep `api_hash` private!)*.

---

### Scenario A: First Machine (Create Your Sovereign Boki Cloud)

```bash
# 1. Link your Telegram account via live terminal QR code (or `boki-cloud auth-phone`)
boki-cloud auth-qr

# 2. Create your passphrase-encrypted recovery kit (back up the .enc file!)
boki-cloud escrow-keys --out ~/Downloads

# 3. Verify live 1.0 PB SSD mount & zero pending chunks
boki-cloud status
```
*On your phone, scan the QR via **Telegram -> Settings -> Devices -> Link Desktop Device**. Boki Cloud automatically creates your private **`Boki Cloud`** channel, places it in a **`Boki Cloud`** chat folder, and pins the encrypted index.*

---

### Scenario B: Deploy on Machine #2, #3, Windows, or Android (Join Existing Drive)

Copy your `boki-cloud-recovery-kit.enc` to the new device, run the 1-command installer above, and execute **one command**:

```bash
# Restores zero-knowledge keys, links MTProto, and pulls your encrypted cloud index!
boki-cloud join /path/to/boki-cloud-recovery-kit.enc
```
*(Add `--phone` on headless servers or Android phones where typing a login code is easier than scanning a QR code on the same screen: `boki-cloud join ~/storage/downloads/boki-cloud-recovery-kit.enc --phone`.)*

---

## CLI Command Reference

| Command | Description |
| :--- | :--- |
| `boki-cloud status` | Displays encryption layers, byte usage, pending Telegram chunks, channel/pin IDs, and mount status |
| `boki-cloud auth-qr` | Links Telegram directly via first-party MTProto QR login (zero `PIL` dependency) |
| `boki-cloud auth-phone` | Links Telegram via phone number + in-app code + optional 2FA password |
| `boki-cloud escrow-keys [--out DIR]` | Exports passphrase-encrypted (`Scrypt + AES-256-GCM`) `boki-cloud-recovery-kit.enc` |
| `boki-cloud escrow-split [-k K] [-n N]` | Splits vault keys into **M-of-N Shamir threshold shares** (`BOKISHR1` over `GF(2^8)`) |
| `boki-cloud join <kit.enc> [--phone]` | Onboards a new Linux/Windows/Android device into an existing Boki Cloud vault |
| `boki-cloud restore-keys <kit.enc>` | Restores `master.key`, `crypt_keys.json`, and local `rclone-boki.conf` from recovery kit |
| `boki-cloud restore-split <s1> <s2>...` | Reconstructs vault keys from any `K` of `N` Shamir threshold shares |
| `boki-cloud recover-index` | Rebuilds local SQLite `index.db` from the pinned encrypted snapshot in `Boki Cloud` |
| `boki-cloud merge-index` | Runs conflict-free CRDT (`LWW-Element-Set + Causal Tombstones`) multi-writer index sync |
| `boki-cloud audit` | Verifies vault permissions (`0700`/`0600`), `BOKI1` chunk `SHA-256` integrity, and escrow status |
| `boki-cloud sync [bisync\|pull\|push]` | Syncs `/sdcard/Boki-Cloud` on non-rooted Android for offline Obsidian mobile access |

---

## Security Threat Model, Telegram Account Risk & Practical Limitations

> [!IMPORTANT]
> **Read before scaling to multi-terabyte workloads.** Client-side encryption guarantees **confidentiality** and **tamper detection**, not infinite free-cloud SLA availability.

1. **Telegram Account & Availability Risk:**
   - The `1.0 PB` figure is the **logical virtual drive capacity** exposed to the OS. Telegram personal accounts enforce practical constraints (`2 GB` per file on free accounts, `4 GB` on Premium; Boki Cloud automatically splits files into `64 MiB` blocks).
   - Sustained high-volume automated uploads can trigger Telegram `FloodWait` pauses, temporary limits, or account suspension under Telegram's Terms of Service. **Always use a dedicated storage Telegram account** rather than your primary social account, keep the `Boki Cloud` channel **strictly private**, start with modest volumes, and treat Boki Cloud as an encrypted mirror/knowledge vault—never your only copy of irreplaceable data.
2. **Vault Directory Trust Boundary (`~/.nun_vault/boki-cloud` / `~/.boki-cloud/vault`):**
   - Your Telegram MTProto `.session` file, `api_hash`, `master.key`, and `crypt_keys.json` reside locally with `0700`/`0600` permissions (or user-scoped NTFS ACLs on Windows, and `AndroidKeyStore` hardware wrapping on Android).
   - Compromise of the local vault directory grants access to both the Telegram storage account and the decryption keys. Run `boki-cloud audit` periodically to verify permissions and chunk integrity.
3. **Eliminating Single-Point Key Recovery (`escrow-split`):**
   - Loss of your `master.key` / `boki-cloud-recovery-kit.enc` (and passphrase) results in permanent data loss. To eliminate single-point failure, use **`boki-cloud escrow-split -k 2 -n 3`** to split your recovery bundle into **2-of-3 Shamir threshold shares** stored across separate physical media (e.g., offline USB, backup HDD, mobile device).

---

## Operational Best Practices (Important!)

1. **Account Isolation:** Use a dedicated Telegram account for storage vaults and keep the **`Boki Cloud`** channel strictly **private** (never share public links from storage channels).
2. **Workload Fit:**
   * **Ideal for Boki Cloud:** Obsidian Knowledge Bases (`Boki-Cloud-Knowledge-Base`), research papers/PDFs, encrypted media, AI model checkpoints, datasets, and off-site archives.
   * **Keep on Physical Local SSD:** High-frequency transactional files such as live database `-wal` files, `node_modules` / `.venv` runtime trees, and active compiler build directories.
3. **Built-in Rate-Limit Shield:** Leave default pacing (`--transfers 2 --tpslimit 4` + 1.5s chunk interval) enabled so automated syncs stay well inside safe MTProto limits without triggering `FloodWait`.

---

## Repository Structure

```text
boki-cloud/
├── boki_cloud_engine.py          # Core MTProto + Loopback WebDAV + CRDT v2 + BOKI1 AES-256-GCM Engine
├── boki_cloud_cli.py             # Cross-Platform CLI Orchestrator (Linux / Windows / Android)
├── boki-cloud                    # Portable POSIX launcher
├── boki-cloud.cmd                # Windows launcher
├── install/
│   ├── linux.sh                  # 1-command Linux installer + systemd user SSD auto-mount
│   ├── windows.ps1               # 1-command Windows 10/11 installer (WinFsp B:\ Virtual SSD)
│   └── android-termux.sh         # 1-command Android Termux installer (SAF WebDAV + Obsidian Sync)
├── mobile/                       # v2.0 Standalone Native Android App (Flutter + Kotlin SAF DocumentsProvider)
│   ├── lib/crypto/boki_crypto.dart
│   ├── lib/services/boki_sync_service.dart
│   ├── lib/main.dart
│   └── android/app/src/main/kotlin/com/bis3946/boki_cloud_mobile/BokiDocumentsProvider.kt
├── docs/
│   └── ANDROID_APP_ROADMAP.md    # Native Android SAF & Cryptographic Architecture Spec
└── tests/
    └── test_crypto_and_index.py  # Automated cryptographic, CRDT multi-writer & tamper-detection suite
```

---

## Running the Test Suites

```bash
# Python Engine + Multi-Writer CRDT Laws + Shamir Threshold SSS + Tamper-Detection Suite
python3 -m unittest discover -s tests -v

# Mobile Dart Crypto: NIST SP 800-38D GCM + RFC 7914 Scrypt KATs + Live Rclone Interop
cd mobile && dart analyze --fatal-infos && dart run tool/verify_interop.dart

# Verify Repository Supply-Chain Checksums
sha256sum -c SHA256SUMS
```

---

## Security Review & Acknowledgments

Boki Cloud's cryptographic verification, supply-chain hardening, threshold key recovery, and threat-model documentation were directly shaped by the **AegisNet ImmuneOS** technical & security review:
* **[@oovelma](https://github.com/oovelma) (Velma CSO)** & **AegisNet ImmuneOS** — *Boki Cloud Technical & Security Review (Soft Observation, 4 December 2026)*, architecture trace, and remediation guidance.
* **Pete PenTester** — Static security analysis & cryptographic Known-Answer Test (KAT) recommendations.

---

## Roadmap
- [x] **v1.0:** Sovereign Double-Encrypted Engine (`XSalsa20-Poly1305` + `AES-256-GCM`), Self-Healing Cloud Index, 1-Command Linux / Windows / Android (Termux) Deployers, Key Escrow (`BOKIKE1`).
- [x] **v1.1:** Conflict-free multi-writer CRDT index merging (`LWW-Element-Set + Causal Tombstones`, automatic background & pre-push merge) across simultaneous writers.
- [x] **v2.0 (Native Android App):** Standalone `.apk` implementing Android `DocumentsProvider` (SAF Virtual SSD in native Android Files & Obsidian without Termux) + Android Hardware Keystore Biometric unlock + 100% wire-compatible `BOKI1` / `RCLONE\x00\x00` / `AES-256-EME` crypto!
- [x] **v2.1 (AegisNet Hardening):** NIST SP 800-38D & RFC 7914 Known-Answer Tests, `SHA256SUMS` installer/rclone supply-chain verification, `GF(2^8)` M-of-N Shamir threshold key recovery (`escrow-split`), and `boki-cloud audit`.

## License
Released under the [MIT License](LICENSE) — Created by **Bojan Petar Milanovic ([@bis3946](https://github.com/bis3946))**.

# Boki Cloud Native Android App (`v2.0`) — Architecture & User Guide

`Boki Cloud v2.0` ships a standalone **Native Android Application (`.apk`)** in [`mobile/`](../mobile/) requiring **zero root** and **zero Termux**.

## Implemented Architecture

1. **Native Android Virtual SSD (`BokiDocumentsProvider.kt` — Storage Access Framework):**
   - Implements Android's `android.provider.documents.DocumentsProvider` (`com.bis3946.boki_cloud_mobile.documents`).
   - Registers **`Boki Cloud (1.0 PB SSD)`** directly inside Android's system **Files** app, **Obsidian**, gallery/media apps, and system document pickers (`ACTION_OPEN_DOCUMENT` / `ACTION_OPEN_DOCUMENT_TREE`).
   - Supports directory listing, streaming read/write (`openDocument`), folder/file creation (`createDocument`), renaming, and recursive deletion with path-traversal protection.

2. **100% Byte-for-Byte Wire & Cryptographic Compatibility (`lib/crypto/boki_crypto.dart`):**
   - **`BOKIKE1` Recovery Kit Unwrapper:** `Scrypt` (`N=32768, r=8, p=1`) + `AES-256-GCM` (`aad="BOKI_KEY_ESCROW_V1"`).
   - **`BOKI1` Cloud Envelope:** `AES-256-GCM` 4 MiB authenticated frames (`aad=uint64be(frame_idx)`) + `BOKI_INDEX_SNAPSHOT_V1` zlib index snapshots.
   - **Layer 1 Rclone Crypt Compatibility:** `Scrypt` (`N=16384, r=8, p=1`) + `RCLONE\x00\x00` `XSalsa20-Poly1305` 64 KiB stream cipher + `IEEE P1619.2 AES-256-EME` `base32hex` filename encryption/decryption.

3. **Android Hardware Keystore & Biometric Lock (`MainActivity.kt`):**
   - Wraps unlocked sovereign keys with a hardware-backed 256-bit `AES/GCM/NoPadding` key inside `AndroidKeyStore` (`boki_cloud_master_wrap_v1`).
   - Enforces device biometric / PIN verification via `KeyguardManager` on startup.

4. **Dual Zero-Knowledge Cloud Sync (`lib/services/boki_sync_service.dart`):**
   - **Direct Telegram Cloud Mode:** Connects directly over HTTPS to `api.telegram.org` (even when your PC is powered OFF) to pull pinned `BOKI_INDEX_SNAPSHOT_V1` snapshots and upload/download double-encrypted `.blk` chunks.
   - **Sovereign Mesh Mode:** Syncs raw `BOKI1` ciphertext + CRDT v2 deltas directly with any Desktop Linux/Windows node (`/_boki_sync/*`) over LAN, WireGuard, ZeroTier, or Tailscale.

## Building from Source

```bash
./mobile/build_apk.sh
# Output: mobile/build/app/outputs/flutter-apk/app-release.apk
```

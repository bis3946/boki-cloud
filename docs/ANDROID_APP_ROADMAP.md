# Boki Cloud Native Android App — Engineering Blueprint (Phase 2)

While `install/android-termux.sh` already provides a 1-command zero-root CLI + SAF WebDAV + Obsidian sync solution today, Phase 2 of **Boki Cloud** builds a standalone **Native Android Application (`.apk`)** requiring zero Termux setup.

## Target Capabilities
1. **Native Android Virtual Drive (`DocumentsProvider` SAF Integration):**
   - Implements Android's `android.provider.documents.DocumentsProvider` API.
   - Makes **Boki Cloud (1.0 PB Encrypted SSD)** appear directly inside Android's native **Files** app, **Obsidian**, **Photo/Video players**, and system file pickers (`ACTION_OPEN_DOCUMENT` / `ACTION_CREATE_DOCUMENT`) — **with zero root required**.
2. **100% Compatible Wire & Crypto Format (`BOKI1` + `BOKIKE1`):**
   - Reads and writes the exact same `BOKI_INDEX_SNAPSHOT_V1`, `BOKIKE1` recovery kit (`Scrypt` + `AES-256-GCM`), and `BOKI1` 4 MiB random-access AEAD frames as Desktop Linux & Windows!
   - Import your existing `boki-cloud-recovery-kit.enc` via QR or file picker, unlock with **Android BiometricPrompt / StrongBox Hardware Keystore**, and browse your desktop files instantaneously on mobile.
3. **Recommended Stack:**
   - **UI & Cross-Platform State:** Flutter (Dart) or Jetpack Compose (Kotlin)
   - **Direct MTProto Engine:** Official **TDLib** (`libtdjson.so` compiled for `arm64-v8a` / `x86_64`) — direct connection to Telegram DCs using user-supplied `api_id` / `api_hash` + QR/Phone login.
   - **Zero-Knowledge Crypto Core:** Rust (`ring` / `aes-gcm` + `xsalsa20poly1305` via `flutter_rust_bridge` / JNI) for native gigabit/s streaming decryption inside `openDocument()` `ParcelFileDescriptor` pipes!
   - **Background Sync:** Android `WorkManager` constraints (Wi-Fi / charging optional) for offline-pinned Knowledge Base folders (`Boki-Cloud-Knowledge-Base`).

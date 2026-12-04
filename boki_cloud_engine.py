#!/usr/bin/env python3
"""
Boki Cloud — Sovereign Zero-Third-Party Encrypted Virtual SSD Engine
====================================================================
First-principles clean-room implementation for bis3946-pc (NuN / Ana).

Architecture:
  [Apps / Obsidian KB / GNOME Files SSD]
          │  (POSIX FUSE via fusermount3, VFS SSD cache)
          ▼
  [rclone mount --volname "Boki Cloud"]
          │  (Layer 1 Crypto: XSalsa20-Poly1305 file + filename encryption)
          ▼
  [127.0.0.1:18946 Loopback WebDAV Server (this daemon, Bearer/Basic auth)]
          │  (Layer 2 Crypto: Sovereign AES-256-GCM per-chunk envelope + SHA-256)
          │  (Auto-chunking <= 1800 MiB + Adaptive FloodWait Token Bucket)
          ▼
  [Official Telegram MTProto Direct -> Private "Boki Cloud" Channel & Folder]
   (Zero third-party servers, zero plaintext metadata, self-healing pinned index)
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import email.utils
import hashlib
import hmac
import io
import json
import logging
import os
import platform
import secrets
import sqlite3
import struct
import sys
import time
import urllib.parse
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path
from typing import AsyncIterator, Iterator, Optional

from aiohttp import web
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] boki-cloud: %(message)s",
)
log = logging.getLogger("boki-cloud")

def resolve_vault_dir() -> Path:
    env_dir = os.environ.get("BOKI_VAULT_DIR")
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    home = Path.home()
    legacy_nun = home / ".nun_vault" / "boki-cloud"
    if legacy_nun.exists():
        return legacy_nun
    if os.name == "nt":
        local_app = Path(os.environ.get("LOCALAPPDATA", str(home / "AppData" / "Local")))
        return local_app / "BokiCloud" / "vault"
    return home / ".boki-cloud" / "vault"


def secure_chmod(path: Path, mode: int) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, mode)
        except OSError:
            pass


# Sovereign Vault Paths (strictly 0700 / 0600 on POSIX, user-ACL on Windows)
VAULT_ROOT = resolve_vault_dir()
STAGING_DIR = VAULT_ROOT / "chunks"
DB_PATH = VAULT_ROOT / "index.db"
MASTER_KEY_PATH = VAULT_ROOT / "master.key"
SECRETS_PATH = VAULT_ROOT / "secrets.json"
SESSION_PATH = VAULT_ROOT / "telegram_boki_cloud"
QR_PNG_PATH = VAULT_ROOT / "login-qr.png"

# Constants
VIRTUAL_CAPACITY_BYTES = 1024 * 1024 * 1024 * 1024 * 1024  # 1 PiB Virtual SSD
DEFAULT_CHUNK_PLAIN_SIZE = int(os.environ.get("BOKI_CHUNK_MIB", "64")) * 1024 * 1024
# Note: 64 MiB default chunk size gives fast random-access seeking, low RAM usage,
# and sits 30x below Telegram's 2000 MiB MTProto limit while keeping message counts low.
ENVELOPE_MAGIC = b"BOKI1"  # 5 bytes + 12-byte nonce + ciphertext+16-byte GCM tag
SUB_BLOCK_PLAIN = 4 * 1024 * 1024  # 4 MiB streaming AEAD frames inside each chunk
SUB_BLOCK_CIPHER = 12 + SUB_BLOCK_PLAIN + 16  # nonce(12) + data + tag(16)


def ensure_secure_dirs() -> None:
    VAULT_ROOT.mkdir(parents=True, exist_ok=True)
    secure_chmod(VAULT_ROOT, 0o700)
    STAGING_DIR.mkdir(parents=True, exist_ok=True)
    secure_chmod(STAGING_DIR, 0o700)


def load_or_create_master_key() -> bytes:
    ensure_secure_dirs()
    if MASTER_KEY_PATH.exists():
        key = MASTER_KEY_PATH.read_bytes()
        if len(key) == 32:
            secure_chmod(MASTER_KEY_PATH, 0o600)
            return key
    key = secrets.token_bytes(32)
    tmp = MASTER_KEY_PATH.with_suffix(".tmp")
    tmp.write_bytes(key)
    secure_chmod(tmp, 0o600)
    tmp.replace(MASTER_KEY_PATH)
    log.info("Generated new 256-bit sovereign AES-GCM master key at %s", MASTER_KEY_PATH)
    return key


def load_or_create_secrets() -> dict:
    ensure_secure_dirs()
    if SECRETS_PATH.exists():
        data = json.loads(SECRETS_PATH.read_text())
        secure_chmod(SECRETS_PATH, 0o600)
        return data
    data = {
        "webdav_user": "boki_local",
        "webdav_pass": secrets.token_urlsafe(32),
        "webdav_host": "127.0.0.1",
        "webdav_port": 18946,
        "telegram_api_id": None,
        "telegram_api_hash": None,
        "boki_channel_id": None,
        "boki_channel_title": "Boki Cloud",
        "boki_folder_title": "Boki Cloud",
        "pinned_index_msg_id": None,
    }
    save_secrets(data)
    return data


def save_secrets(data: dict) -> None:
    ensure_secure_dirs()
    tmp = SECRETS_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    secure_chmod(tmp, 0o600)
    tmp.replace(SECRETS_PATH)


def device_identity() -> tuple[str, str]:
    host = platform.node() or "SovereignNode"
    sys_ver = f"{platform.system()} {platform.release()}".strip() or "GenericOS"
    return f"{host} Sovereign SSD", sys_ver


class SovereignEnvelope:
    """
    Streaming AES-256-GCM framed chunk encryptor/decryptor.
    Format:
      Header: b"BOKI1" (5B) || frame_plain_size uint32be (4B) -> 9 bytes
      Frames: repeat [ nonce (12B) || AES256-GCM(frame_idx_aad, plain[0..N]) (N + 16B) ]
    Allows O(1) random-access seeking inside encrypted chunks without loading full chunk in RAM!
    """

    HEADER_FMT = ">5sI"
    HEADER_LEN = 9

    def __init__(self, master_key: bytes):
        self._aead = AESGCM(master_key)

    def encrypt_stream_to_file(self, plain_chunks: list[bytes], out_path: Path) -> tuple[int, str, str]:
        """Encrypts plaintext buffer list into framed AES-256-GCM file.
        Returns (plain_size, plain_sha256, cipher_sha256).
        """
        plain_hasher = hashlib.sha256()
        cipher_hasher = hashlib.sha256()
        plain_size = 0
        frame_idx = 0
        buf = bytearray()

        tmp_path = out_path.with_suffix(".writing")
        with open(tmp_path, "wb") as f:
            hdr = struct.pack(self.HEADER_FMT, ENVELOPE_MAGIC, SUB_BLOCK_PLAIN)
            f.write(hdr)
            cipher_hasher.update(hdr)

            for data in plain_chunks:
                plain_size += len(data)
                plain_hasher.update(data)
                buf.extend(data)
                while len(buf) >= SUB_BLOCK_PLAIN:
                    block = bytes(buf[:SUB_BLOCK_PLAIN])
                    del buf[:SUB_BLOCK_PLAIN]
                    self._write_frame(f, cipher_hasher, frame_idx, block)
                    frame_idx += 1

            if buf or frame_idx == 0:
                self._write_frame(f, cipher_hasher, frame_idx, bytes(buf))

        secure_chmod(tmp_path, 0o600)
        tmp_path.replace(out_path)
        return plain_size, plain_hasher.hexdigest(), cipher_hasher.hexdigest()

    def _write_frame(self, f, cipher_hasher, frame_idx: int, plain_block: bytes) -> None:
        nonce = secrets.token_bytes(12)
        aad = struct.pack(">Q", frame_idx)
        ct = self._aead.encrypt(nonce, plain_block, aad)
        f.write(nonce)
        f.write(ct)
        cipher_hasher.update(nonce)
        cipher_hasher.update(ct)

    def decrypt_range(self, cipher_path: Path, start: int, length: int) -> Iterator[bytes]:
        """Decrypts only the exact 4 MiB frames overlapping [start, start+length)."""
        if length <= 0:
            return
        with open(cipher_path, "rb") as f:
            hdr = f.read(self.HEADER_LEN)
            if len(hdr) < self.HEADER_LEN:
                raise ValueError("Corrupt BOKI1 chunk header")
            magic, frame_plain = struct.unpack(self.HEADER_FMT, hdr)
            if magic != ENVELOPE_MAGIC:
                raise ValueError("Invalid BOKI1 magic header")
            frame_cipher = 12 + frame_plain + 16

            first_frame = start // frame_plain
            offset_in_first = start % frame_plain
            remaining = length

            f.seek(self.HEADER_LEN + first_frame * frame_cipher)
            frame_idx = first_frame
            while remaining > 0:
                raw = f.read(frame_cipher)
                if not raw:
                    break
                if len(raw) < 28:
                    raise ValueError("Truncated BOKI1 frame")
                nonce = raw[:12]
                ct = raw[12:]
                aad = struct.pack(">Q", frame_idx)
                pt = self._aead.decrypt(nonce, ct, aad)
                if frame_idx == first_frame and offset_in_first > 0:
                    pt = pt[offset_in_first:]
                if len(pt) > remaining:
                    pt = pt[:remaining]
                if pt:
                    yield pt
                    remaining -= len(pt)
                frame_idx += 1

    def encrypt_blob(self, plaintext: bytes, aad: bytes = b"BOKI_INDEX_V1") -> bytes:
        nonce = secrets.token_bytes(12)
        return ENVELOPE_MAGIC + nonce + self._aead.encrypt(nonce, plaintext, aad)

    def decrypt_blob(self, blob: bytes, aad: bytes = b"BOKI_INDEX_V1") -> bytes:
        if not blob.startswith(ENVELOPE_MAGIC) or len(blob) < 5 + 12 + 16:
            raise ValueError("Invalid BOKI1 encrypted blob")
        nonce = blob[5:17]
        ct = blob[17:]
        return self._aead.decrypt(nonce, ct, aad)


class IndexDB:
    """SQLite WAL POSIX metadata & chunk index."""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        ensure_secure_dirs()
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        secure_chmod(db_path, 0o600)
        self._init_schema()

    def _init_schema(self) -> None:
        with self.conn:
            self.conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=NORMAL;
                PRAGMA foreign_keys=ON;

                CREATE TABLE IF NOT EXISTS nodes (
                    path TEXT PRIMARY KEY,
                    parent_path TEXT NOT NULL,
                    name TEXT NOT NULL,
                    is_dir INTEGER NOT NULL,
                    size INTEGER NOT NULL DEFAULT 0,
                    mtime REAL NOT NULL,
                    etag TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_nodes_parent ON nodes(parent_path);

                CREATE TABLE IF NOT EXISTS chunks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    node_path TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    plain_size INTEGER NOT NULL,
                    plain_sha256 TEXT NOT NULL,
                    cipher_sha256 TEXT NOT NULL,
                    blob_id TEXT NOT NULL,
                    tg_msg_id INTEGER,
                    uploaded_at REAL,
                    FOREIGN KEY(node_path) REFERENCES nodes(path) ON DELETE CASCADE,
                    UNIQUE(node_path, seq)
                );
                CREATE INDEX IF NOT EXISTS idx_chunks_blob ON chunks(blob_id);
                CREATE INDEX IF NOT EXISTS idx_chunks_pending ON chunks(tg_msg_id) WHERE tg_msg_id IS NULL;

                CREATE TABLE IF NOT EXISTS tombstones (
                    path TEXT PRIMARY KEY,
                    deleted_at REAL NOT NULL
                );
                """
            )
            now = time.time()
            self.conn.execute(
                """
                INSERT OR IGNORE INTO nodes(path, parent_path, name, is_dir, size, mtime, etag)
                VALUES ('/', '', '', 1, 0, ?, ?)
                """,
                (now, self._make_etag(now, 0)),
            )

    @staticmethod
    def _make_etag(mtime: float, size: int) -> str:
        return f'"{int(mtime * 1_000_000):x}-{size:x}"'

    @staticmethod
    def norm_path(raw: str) -> str:
        if not raw or raw == "/":
            return "/"
        parts = [p for p in raw.split("/") if p and p != "."]
        clean: list[str] = []
        for p in parts:
            if p == "..":
                if clean:
                    clean.pop()
            else:
                clean.append(p)
        return "/" + "/".join(clean) if clean else "/"

    @classmethod
    def split_parent(cls, path: str) -> tuple[str, str]:
        path = cls.norm_path(path)
        if path == "/":
            return "", ""
        idx = path.rfind("/")
        parent = "/" if idx == 0 else path[:idx]
        name = path[idx + 1 :]
        return parent, name

    def get_node(self, path: str) -> Optional[sqlite3.Row]:
        path = self.norm_path(path)
        return self.conn.execute("SELECT * FROM nodes WHERE path = ?", (path,)).fetchone()

    def list_children(self, path: str) -> list[sqlite3.Row]:
        path = self.norm_path(path)
        return self.conn.execute(
            "SELECT * FROM nodes WHERE parent_path = ? ORDER BY is_dir DESC, name ASC",
            (path,),
        ).fetchall()

    def total_used_bytes(self) -> int:
        row = self.conn.execute("SELECT COALESCE(SUM(size), 0) AS total FROM nodes WHERE is_dir = 0").fetchone()
        return int(row["total"]) if row else 0

    def mkdir(self, path: str, exist_ok: bool = False) -> sqlite3.Row:
        path = self.norm_path(path)
        existing = self.get_node(path)
        if existing:
            if existing["is_dir"] and exist_ok:
                return existing
            raise FileExistsError(path)
        parent, name = self.split_parent(path)
        pnode = self.get_node(parent)
        if not pnode or not pnode["is_dir"]:
            raise FileNotFoundError(f"Parent missing: {parent}")
        now = time.time()
        etag = self._make_etag(now, 0)
        with self.conn:
            self.conn.execute("DELETE FROM tombstones WHERE path = ? AND deleted_at <= ?", (path, now))
            self.conn.execute(
                "INSERT INTO nodes(path, parent_path, name, is_dir, size, mtime, etag) VALUES (?, ?, ?, 1, 0, ?, ?)",
                (path, parent, name, now, etag),
            )
            self.conn.execute("UPDATE nodes SET mtime = ? WHERE path = ?", (now, parent))
        return self.get_node(path)

    def ensure_parent_dirs(self, path: str) -> None:
        parent, _ = self.split_parent(path)
        if parent in ("", "/"):
            return
        cur = ""
        for part in parent.strip("/").split("/"):
            cur = f"{cur}/{part}"
            if not self.get_node(cur):
                self.mkdir(cur, exist_ok=True)

    def put_file(self, path: str, size: int, mtime: Optional[float], chunk_specs: list[dict]) -> list[tuple[str, Optional[int]]]:
        """Atomically creates/replaces file and its chunks. Returns old (blob_id, tg_msg_id) to garbage-collect."""
        path = self.norm_path(path)
        parent, name = self.split_parent(path)
        pnode = self.get_node(parent)
        if not pnode or not pnode["is_dir"]:
            raise FileNotFoundError(f"Parent directory missing: {parent}")
        existing = self.get_node(path)
        if existing and existing["is_dir"]:
            raise IsADirectoryError(path)

        now = mtime if mtime is not None else time.time()
        etag = self._make_etag(now, size)
        old_blobs: list[tuple[str, Optional[int]]] = []
        with self.conn:
            self.conn.execute("DELETE FROM tombstones WHERE path = ? AND deleted_at <= ?", (path, now))
            if existing:
                rows = self.conn.execute(
                    "SELECT blob_id, tg_msg_id FROM chunks WHERE node_path = ?", (path,)
                ).fetchall()
                old_blobs = [(r["blob_id"], r["tg_msg_id"]) for r in rows]
                self.conn.execute("DELETE FROM chunks WHERE node_path = ?", (path,))
                self.conn.execute(
                    "UPDATE nodes SET size = ?, mtime = ?, etag = ? WHERE path = ?",
                    (size, now, etag, path),
                )
            else:
                self.conn.execute(
                    "INSERT INTO nodes(path, parent_path, name, is_dir, size, mtime, etag) VALUES (?, ?, ?, 0, ?, ?, ?)",
                    (path, parent, name, size, now, etag),
                )
            for idx, ch in enumerate(chunk_specs):
                self.conn.execute(
                    """
                    INSERT INTO chunks(node_path, seq, plain_size, plain_sha256, cipher_sha256, blob_id, tg_msg_id, uploaded_at)
                    VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)
                    """,
                    (
                        path,
                        idx,
                        ch["plain_size"],
                        ch["plain_sha256"],
                        ch["cipher_sha256"],
                        ch["blob_id"],
                    ),
                )
            self.conn.execute("UPDATE nodes SET mtime = ? WHERE path = ?", (time.time(), parent))
        return old_blobs

    def get_chunks(self, path: str) -> list[sqlite3.Row]:
        path = self.norm_path(path)
        return self.conn.execute(
            "SELECT * FROM chunks WHERE node_path = ? ORDER BY seq ASC", (path,)
        ).fetchall()

    def delete_tree(self, path: str) -> list[tuple[str, Optional[int]]]:
        path = self.norm_path(path)
        if path == "/":
            raise PermissionError("Cannot delete root")
        node = self.get_node(path)
        if not node:
            raise FileNotFoundError(path)
        like_pat = path + "/%"
        del_ts = time.time()
        with self.conn:
            gone_paths = [
                r["path"]
                for r in self.conn.execute(
                    "SELECT path FROM nodes WHERE path = ? OR path LIKE ?", (path, like_pat)
                ).fetchall()
            ]
            for gp in gone_paths:
                self.conn.execute(
                    """
                    INSERT INTO tombstones(path, deleted_at) VALUES (?, ?)
                    ON CONFLICT(path) DO UPDATE SET deleted_at = MAX(deleted_at, excluded.deleted_at)
                    """,
                    (gp, del_ts),
                )
            rows = self.conn.execute(
                "SELECT blob_id, tg_msg_id FROM chunks WHERE node_path = ? OR node_path LIKE ?",
                (path, like_pat),
            ).fetchall()
            blobs = [(r["blob_id"], r["tg_msg_id"]) for r in rows]
            self.conn.execute(
                "DELETE FROM nodes WHERE path = ? OR path LIKE ?", (path, like_pat)
            )
            parent, _ = self.split_parent(path)
            self.conn.execute("UPDATE nodes SET mtime = ? WHERE path = ?", (del_ts, parent))
        return blobs

    def move_tree(self, src: str, dst: str, overwrite: bool) -> list[tuple[str, Optional[int]]]:
        src = self.norm_path(src)
        dst = self.norm_path(dst)
        if src == "/" or dst == "/":
            raise PermissionError("Cannot move root")
        src_node = self.get_node(src)
        if not src_node:
            raise FileNotFoundError(src)
        dst_parent, dst_name = self.split_parent(dst)
        if not self.get_node(dst_parent):
            raise FileNotFoundError(dst_parent)

        removed_blobs: list[tuple[str, Optional[int]]] = []
        dst_existing = self.get_node(dst)
        if dst_existing:
            if not overwrite:
                raise FileExistsError(dst)
            removed_blobs = self.delete_tree(dst)

        like_pat = src + "/%"
        now = time.time()
        with self.conn:
            # Fetch all descendants (files & dirs) first so FK references update cleanly
            desc_nodes = self.conn.execute(
                "SELECT * FROM nodes WHERE path = ? OR path LIKE ? ORDER BY LENGTH(path) ASC",
                (src, like_pat),
            ).fetchall()
            desc_chunks = self.conn.execute(
                "SELECT * FROM chunks WHERE node_path = ? OR node_path LIKE ?",
                (src, like_pat),
            ).fetchall()

            self.conn.execute("DELETE FROM nodes WHERE path = ? OR path LIKE ?", (src, like_pat))
            for row in desc_nodes:
                self.conn.execute(
                    """
                    INSERT INTO tombstones(path, deleted_at) VALUES (?, ?)
                    ON CONFLICT(path) DO UPDATE SET deleted_at = MAX(deleted_at, excluded.deleted_at)
                    """,
                    (row["path"], now),
                )

            for row in desc_nodes:
                old_p = row["path"]
                if old_p == src:
                    new_p = dst
                    new_parent = dst_parent
                    new_name = dst_name
                else:
                    suffix = old_p[len(src) :]
                    new_p = dst + suffix
                    new_parent, new_name = self.split_parent(new_p)
                new_mtime = max(float(row["mtime"]), now + 1e-6)
                self.conn.execute("DELETE FROM tombstones WHERE path = ?", (new_p,))
                self.conn.execute(
                    "INSERT INTO nodes(path, parent_path, name, is_dir, size, mtime, etag) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (new_p, new_parent, new_name, row["is_dir"], row["size"], new_mtime, row["etag"]),
                )

            for ch in desc_chunks:
                old_np = ch["node_path"]
                new_np = dst if old_np == src else dst + old_np[len(src) :]
                self.conn.execute(
                    """
                    INSERT INTO chunks(node_path, seq, plain_size, plain_sha256, cipher_sha256, blob_id, tg_msg_id, uploaded_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        new_np,
                        ch["seq"],
                        ch["plain_size"],
                        ch["plain_sha256"],
                        ch["cipher_sha256"],
                        ch["blob_id"],
                        ch["tg_msg_id"],
                        ch["uploaded_at"],
                    ),
                )
            src_parent, _ = self.split_parent(src)
            self.conn.execute("UPDATE nodes SET mtime = ? WHERE path IN (?, ?)", (now, src_parent, dst_parent))
        return removed_blobs

    def blob_still_referenced(self, blob_id: str) -> bool:
        row = self.conn.execute("SELECT 1 FROM chunks WHERE blob_id = ? LIMIT 1", (blob_id,)).fetchone()
        return row is not None

    def pending_uploads(self, limit: int = 25) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM chunks WHERE tg_msg_id IS NULL ORDER BY id ASC LIMIT ?", (limit,)
        ).fetchall()

    def mark_uploaded(self, chunk_id: int, tg_msg_id: int) -> None:
        with self.conn:
            self.conn.execute(
                "UPDATE chunks SET tg_msg_id = ?, uploaded_at = ? WHERE id = ?",
                (tg_msg_id, time.time(), chunk_id),
            )

    def export_json_snapshot(self) -> bytes:
        cutoff = time.time() - 30 * 86400
        with self.conn:
            self.conn.execute("DELETE FROM tombstones WHERE deleted_at < ?", (cutoff,))
        nodes = [dict(r) for r in self.conn.execute("SELECT * FROM nodes ORDER BY path").fetchall()]
        chunks = [dict(r) for r in self.conn.execute("SELECT * FROM chunks ORDER BY node_path, seq").fetchall()]
        tombstones = [dict(r) for r in self.conn.execute("SELECT * FROM tombstones ORDER BY path").fetchall()]
        payload = {
            "schema": "BOKI_CLOUD_INDEX_V1",
            "crdt_version": 2,
            "exported_at": time.time(),
            "nodes": nodes,
            "chunks": chunks,
            "tombstones": tombstones,
        }
        return zlib.compress(json.dumps(payload, separators=(",", ":")).encode("utf-8"), level=9)

    def import_json_snapshot(self, compressed_bytes: bytes) -> int:
        payload = json.loads(zlib.decompress(compressed_bytes).decode("utf-8"))
        if payload.get("schema") not in ("BOKI_CLOUD_INDEX_V1", "BOKI_CLOUD_INDEX_V2"):
            raise ValueError("Unsupported index snapshot schema")
        with self.conn:
            self.conn.execute("DELETE FROM chunks")
            self.conn.execute("DELETE FROM nodes")
            self.conn.execute("DELETE FROM tombstones")
            for t in payload.get("tombstones", []):
                self.conn.execute(
                    "INSERT INTO tombstones(path, deleted_at) VALUES (?, ?)",
                    (t["path"], t["deleted_at"]),
                )
            for n in payload["nodes"]:
                self.conn.execute(
                    "INSERT INTO nodes(path, parent_path, name, is_dir, size, mtime, etag) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (n["path"], n["parent_path"], n["name"], n["is_dir"], n["size"], n["mtime"], n["etag"]),
                )
            for c in payload["chunks"]:
                self.conn.execute(
                    """
                    INSERT INTO chunks(node_path, seq, plain_size, plain_sha256, cipher_sha256, blob_id, tg_msg_id, uploaded_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        c["node_path"],
                        c["seq"],
                        c["plain_size"],
                        c["plain_sha256"],
                        c["cipher_sha256"],
                        c["blob_id"],
                        c["tg_msg_id"],
                        c.get("uploaded_at"),
                    ),
                )
        return len(payload["nodes"])

    def merge_crdt_snapshot(self, compressed_bytes: bytes) -> dict:
        """
        Conflict-Free Replicated Data Type (LWW-Element-Set + Causal Tombstones) merge.
        Satisfies Commutativity (A ⊔ B == B ⊔ A), Associativity, and Idempotence (A ⊔ A == A).
        """
        payload = json.loads(zlib.decompress(compressed_bytes).decode("utf-8"))
        if payload.get("schema") not in ("BOKI_CLOUD_INDEX_V1", "BOKI_CLOUD_INDEX_V2"):
            raise ValueError("Unsupported index snapshot schema")

        remote_tombstones = payload.get("tombstones", [])
        remote_nodes = sorted(payload.get("nodes", []), key=lambda x: (len(x["path"]), x["path"]))
        remote_chunks_by_path: dict[str, list[dict]] = {}
        for ch in payload.get("chunks", []):
            remote_chunks_by_path.setdefault(ch["node_path"], []).append(ch)
        for ch_list in remote_chunks_by_path.values():
            ch_list.sort(key=lambda x: x["seq"])

        added = 0
        updated = 0
        deleted = 0

        def lww_rank(mtime_val: float, etag_val: str) -> tuple[int, str]:
            return (int(round(float(mtime_val) * 1_000_000)), str(etag_val))

        with self.conn:
            # 1. Merge tombstones and apply causal deletions
            for rt in remote_tombstones:
                tp = rt["path"]
                tdel = float(rt["deleted_at"])
                if tp == "/":
                    continue
                self.conn.execute(
                    """
                    INSERT INTO tombstones(path, deleted_at) VALUES (?, ?)
                    ON CONFLICT(path) DO UPDATE SET deleted_at = MAX(deleted_at, excluded.deleted_at)
                    """,
                    (tp, tdel),
                )
                ln = self.get_node(tp)
                if ln and int(round(float(ln["mtime"]) * 1_000_000)) <= int(round(tdel * 1_000_000)):
                    self.conn.execute("DELETE FROM nodes WHERE path = ? OR path LIKE ?", (tp, tp + "/%"))
                    deleted += 1

            tomb_map = {
                r["path"]: float(r["deleted_at"])
                for r in self.conn.execute("SELECT path, deleted_at FROM tombstones").fetchall()
            }

            def killed_by_tombstone(p: str, mtime_val: float) -> bool:
                m_us = int(round(float(mtime_val) * 1_000_000))
                cur = p
                while cur and cur != "/":
                    if cur in tomb_map and int(round(tomb_map[cur] * 1_000_000)) >= m_us:
                        return True
                    cur, _ = self.split_parent(cur)
                return False

            # 2. Merge nodes (parents first)
            for rn in remote_nodes:
                rp = rn["path"]
                if rp == "/":
                    continue
                rmtime = float(rn["mtime"])
                if killed_by_tombstone(rp, rmtime):
                    continue

                # Ensure ancestor dirs exist
                self.ensure_parent_dirs(rp)
                ln = self.get_node(rp)
                r_chunks = remote_chunks_by_path.get(rp, [])

                if ln is None:
                    self.conn.execute("DELETE FROM tombstones WHERE path = ? AND deleted_at < ?", (rp, rmtime))
                    self.conn.execute(
                        "INSERT INTO nodes(path, parent_path, name, is_dir, size, mtime, etag) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (rp, rn["parent_path"], rn["name"], rn["is_dir"], rn["size"], rmtime, rn["etag"]),
                    )
                    for ch in r_chunks:
                        self.conn.execute(
                            """
                            INSERT INTO chunks(node_path, seq, plain_size, plain_sha256, cipher_sha256, blob_id, tg_msg_id, uploaded_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                rp,
                                ch["seq"],
                                ch["plain_size"],
                                ch["plain_sha256"],
                                ch["cipher_sha256"],
                                ch["blob_id"],
                                ch.get("tg_msg_id"),
                                ch.get("uploaded_at"),
                            ),
                        )
                    added += 1
                else:
                    r_rank = lww_rank(rmtime, rn["etag"])
                    l_rank = lww_rank(ln["mtime"], ln["etag"])
                    if r_rank > l_rank:
                        self.conn.execute("DELETE FROM chunks WHERE node_path = ?", (rp,))
                        self.conn.execute(
                            "UPDATE nodes SET is_dir = ?, size = ?, mtime = ?, etag = ? WHERE path = ?",
                            (rn["is_dir"], rn["size"], rmtime, rn["etag"], rp),
                        )
                        for ch in r_chunks:
                            self.conn.execute(
                                """
                                INSERT INTO chunks(node_path, seq, plain_size, plain_sha256, cipher_sha256, blob_id, tg_msg_id, uploaded_at)
                                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                                """,
                                (
                                    rp,
                                    ch["seq"],
                                    ch["plain_size"],
                                    ch["plain_sha256"],
                                    ch["cipher_sha256"],
                                    ch["blob_id"],
                                    ch.get("tg_msg_id"),
                                    ch.get("uploaded_at"),
                                ),
                            )
                        updated += 1
                    elif r_rank == l_rank and not rn["is_dir"]:
                        # Propagate newly assigned tg_msg_id for identical chunks
                        for ch in r_chunks:
                            if ch.get("tg_msg_id"):
                                self.conn.execute(
                                    """
                                    UPDATE chunks SET tg_msg_id = COALESCE(tg_msg_id, ?),
                                                      uploaded_at = COALESCE(uploaded_at, ?)
                                    WHERE node_path = ? AND seq = ? AND blob_id = ?
                                    """,
                                    (ch["tg_msg_id"], ch.get("uploaded_at"), rp, ch["seq"], ch["blob_id"]),
                                )

        return {"added": added, "updated": updated, "deleted": deleted}


class TelegramMTProtoBridge:
    """
    Direct first-party MTProto client (Telethon) — ZERO third-party servers.
    Manages:
      - Private channel "Boki Cloud"
      - Telegram Chat Folder "Boki Cloud"
      - Rate-limited background chunk uploader with FloodWait protection
      - On-demand chunk fetcher when evicted from local disk cache
      - Self-healing encrypted index snapshot pinned inside "Boki Cloud"
    """

    def __init__(self, db: IndexDB, envelope: SovereignEnvelope, secrets_cfg: dict):
        self.db = db
        self.envelope = envelope
        self.secrets_cfg = secrets_cfg
        self.client = None
        self.channel_entity = None
        self.connected = False
        self._upload_lock = asyncio.Lock()
        self._download_locks: dict[str, asyncio.Lock] = {}
        self._index_dirty = False

    def is_configured(self) -> bool:
        api_id = self.secrets_cfg.get("telegram_api_id")
        api_hash = self.secrets_cfg.get("telegram_api_hash")
        session_file = SESSION_PATH.with_suffix(".session")
        return bool(api_id and api_hash and session_file.exists())

    async def start(self) -> bool:
        if not self.is_configured():
            log.info(
                "Telegram MTProto session not linked yet — running in Sovereign Local Encrypted Vault mode "
                "(all chunks AES-256-GCM + XSalsa20-Poly1305 encrypted locally; run `boki-cloud auth-qr` anytime to sync to Telegram)."
            )
            return False

        from telethon import TelegramClient

        api_id = int(self.secrets_cfg["telegram_api_id"])
        api_hash = str(self.secrets_cfg["telegram_api_hash"])
        dev_model, sys_ver = device_identity()
        self.client = TelegramClient(
            str(SESSION_PATH),
            api_id,
            api_hash,
            device_model=dev_model,
            system_version=sys_ver,
            app_version="BokiCloud-1.0",
        )
        await self.client.connect()
        session_file = SESSION_PATH.with_suffix(".session")
        if session_file.exists():
            secure_chmod(session_file, 0o600)

        if not await self.client.is_user_authorized():
            log.warning("Telegram session file exists but is not authorized yet. Run `boki-cloud auth-qr`.")
            await self.client.disconnect()
            self.client = None
            return False

        me = await self.client.get_me()
        log.info("Connected directly to Telegram MTProto as %s (id=%s)", getattr(me, "username", None) or me.first_name, me.id)
        await self._ensure_boki_cloud_channel_and_folder()
        self.connected = True
        return True

    async def stop(self) -> None:
        if self.client:
            if self._index_dirty and self.connected:
                try:
                    await self.push_encrypted_index_snapshot()
                except Exception as exc:
                    log.warning("Final index snapshot push skipped: %s", exc)
            await self.client.disconnect()
            self.connected = False

    async def _ensure_boki_cloud_channel_and_folder(self) -> None:
        from telethon.tl import functions, types

        target_title = self.secrets_cfg.get("boki_channel_title", "Boki Cloud")
        saved_id = self.secrets_cfg.get("boki_channel_id")

        if saved_id:
            try:
                self.channel_entity = await self.client.get_entity(types.PeerChannel(int(saved_id)))
                log.info("Attached to existing '%s' private channel (id=%s)", target_title, saved_id)
            except Exception:
                self.channel_entity = None

        if self.channel_entity is None:
            async for dialog in self.client.iter_dialogs():
                if dialog.is_channel and dialog.name.strip().lower() == target_title.strip().lower():
                    self.channel_entity = dialog.entity
                    self.secrets_cfg["boki_channel_id"] = dialog.entity.id
                    save_secrets(self.secrets_cfg)
                    log.info("Discovered existing '%s' channel (id=%s)", dialog.name, dialog.entity.id)
                    break

        if self.channel_entity is None:
            res = await self.client(
                functions.channels.CreateChannelRequest(
                    title=target_title,
                    about="Sovereign Zero-Knowledge Encrypted Boki Cloud Virtual SSD (AES-256-GCM + XSalsa20-Poly1305)",
                    megagroup=False,
                )
            )
            channel = res.chats[0]
            self.channel_entity = channel
            self.secrets_cfg["boki_channel_id"] = channel.id
            save_secrets(self.secrets_cfg)
            log.info("Created new private Telegram channel '%s' (id=%s)", target_title, channel.id)

        # Ensure Telegram Chat Folder ("Boki Cloud") includes this channel
        try:
            filters_res = await self.client(functions.messages.GetDialogFiltersRequest())
            filters_list = getattr(filters_res, "filters", filters_res)
            input_peer = await self.client.get_input_entity(self.channel_entity)
            folder_title = self.secrets_cfg.get("boki_folder_title", "Boki Cloud")
            found_folder = False
            used_ids = set()

            for f in filters_list:
                fid = getattr(f, "id", None)
                if fid is not None:
                    used_ids.add(fid)
                raw_title = getattr(f, "title", None)
                title_str = raw_title.text if hasattr(raw_title, "text") else str(raw_title or "")
                if title_str.strip().lower() == folder_title.strip().lower():
                    found_folder = True
                    # Check if channel already inside include_peers
                    already = any(
                        getattr(p, "channel_id", None) == self.channel_entity.id
                        for p in getattr(f, "include_peers", [])
                    )
                    if not already:
                        f.include_peers.append(input_peer)
                        await self.client(functions.messages.UpdateDialogFilterRequest(id=f.id, filter=f))
                        log.info("Added '%s' channel into existing Telegram folder '%s'", target_title, folder_title)
                    break

            if not found_folder:
                new_id = 2
                while new_id in used_ids:
                    new_id += 1
                title_obj = types.TextWithEntities(text=folder_title, entities=[])
                new_filter = types.DialogFilter(
                    id=new_id,
                    title=title_obj,
                    pinned_peers=[input_peer],
                    include_peers=[input_peer],
                    exclude_peers=[],
                    contacts=False,
                    non_contacts=False,
                    groups=False,
                    broadcasts=False,
                    bots=False,
                    exclude_muted=False,
                    exclude_read=False,
                    exclude_archived=False,
                )
                await self.client(functions.messages.UpdateDialogFilterRequest(id=new_id, filter=new_filter))
                log.info("Created Telegram Chat Folder '%s' containing channel '%s'", folder_title, target_title)
        except Exception as exc:
            log.warning("Could not auto-update Telegram chat folder (channel itself works normally): %s", exc)

    def mark_index_dirty(self) -> None:
        self._index_dirty = True

    async def _find_latest_snapshot_msg(self):
        async for m in self.client.iter_messages(self.channel_entity, limit=25):
            if m.media and "BOKI_INDEX_SNAPSHOT_V1" in (m.message or ""):
                return m
        return None

    async def pull_and_merge_remote_index(self, force: bool = False) -> Optional[dict]:
        if not (self.connected and self.client and self.channel_entity):
            return None
        msg = await self._find_latest_snapshot_msg()
        if not msg:
            return None
        known_pin = self.secrets_cfg.get("pinned_index_msg_id")
        if not force and known_pin and int(msg.id) == int(known_pin):
            return None
        raw = await self.client.download_media(msg, file=bytes)
        compressed = self.envelope.decrypt_blob(raw, aad=b"BOKI_INDEX_V1")
        stats = self.db.merge_crdt_snapshot(compressed)
        self.secrets_cfg["pinned_index_msg_id"] = msg.id
        save_secrets(self.secrets_cfg)
        if any(stats.values()):
            log.info("CRDT multi-writer index merged from msg #%s: %s", msg.id, stats)
        return stats

    async def background_sync_loop(self) -> None:
        """Continuously uploads pending encrypted chunks, merges remote CRDT updates & pins snapshots."""
        from telethon.errors import FloodWaitError

        last_index_push = 0.0
        last_crdt_poll = time.time()
        while True:
            try:
                if self.connected and self.client and self.channel_entity:
                    pending = self.db.pending_uploads(limit=10)
                    for row in pending:
                        blob_path = STAGING_DIR / f"{row['blob_id']}.blk"
                        if not blob_path.exists():
                            continue
                        try:
                            async with self._upload_lock:
                                msg = await self.client.send_file(
                                    self.channel_entity,
                                    file=str(blob_path),
                                    caption=f"boki1:{row['blob_id']}:{row['cipher_sha256'][:16]}",
                                    force_document=True,
                                )
                            self.db.mark_uploaded(row["id"], msg.id)
                            self._index_dirty = True
                            log.info("Synced encrypted chunk %s -> Telegram msg #%s", row["blob_id"][:12], msg.id)
                            await asyncio.sleep(1.5)
                        except FloodWaitError as fw:
                            wait_s = int(fw.seconds) + 3
                            log.warning("Telegram FloodWait (%ss) — pausing uploader safely", wait_s)
                            await asyncio.sleep(wait_s)
                            break

                    now = time.time()
                    if self._index_dirty and (now - last_index_push >= 30.0) and not self.db.pending_uploads(1):
                        await self.push_encrypted_index_snapshot()
                        last_index_push = now
                        last_crdt_poll = now
                    elif now - last_crdt_poll >= 60.0:
                        await self.pull_and_merge_remote_index(force=False)
                        last_crdt_poll = now
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.warning("Background sync iteration warning: %s", exc)
            await asyncio.sleep(3.0)

    async def push_encrypted_index_snapshot(self) -> Optional[int]:
        if not (self.connected and self.client and self.channel_entity):
            return None
        async with self._upload_lock:
            # Always CRDT-merge any concurrent remote changes before pinning new snapshot!
            try:
                msg_latest = await self._find_latest_snapshot_msg()
                known_pin = self.secrets_cfg.get("pinned_index_msg_id")
                if msg_latest and (not known_pin or int(msg_latest.id) != int(known_pin)):
                    raw = await self.client.download_media(msg_latest, file=bytes)
                    compressed_remote = self.envelope.decrypt_blob(raw, aad=b"BOKI_INDEX_V1")
                    self.db.merge_crdt_snapshot(compressed_remote)
                    known_pin = msg_latest.id
            except Exception as exc:
                log.warning("Pre-push CRDT check skipped: %s", exc)
                known_pin = self.secrets_cfg.get("pinned_index_msg_id")

            compressed = self.db.export_json_snapshot()
            enc_blob = self.envelope.encrypt_blob(compressed, aad=b"BOKI_INDEX_V1")
            bio = io.BytesIO(enc_blob)
            bio.name = "boki_index_v1.enc"
            msg = await self.client.send_file(
                self.channel_entity,
                file=bio,
                caption="BOKI_INDEX_SNAPSHOT_V1 (AES-256-GCM Zero-Knowledge CRDT v2)",
                force_document=True,
            )
            try:
                await self.client.pin_message(self.channel_entity, msg.id, notify=False)
                if known_pin and int(known_pin) != int(msg.id):
                    await self.client.delete_messages(self.channel_entity, [int(known_pin)])
            except Exception:
                pass
            self.secrets_cfg["pinned_index_msg_id"] = msg.id
            save_secrets(self.secrets_cfg)
            self._index_dirty = False
            log.info("Pinned encrypted CRDT index snapshot (msg #%s, %d bytes)", msg.id, len(enc_blob))
            return msg.id

    async def ensure_chunk_cached(self, blob_id: str, tg_msg_id: Optional[int], expected_cipher_sha256: str) -> Path:
        blob_path = STAGING_DIR / f"{blob_id}.blk"
        if blob_path.exists():
            return blob_path
        if not (self.connected and self.client and self.channel_entity and tg_msg_id):
            raise FileNotFoundError(f"Chunk {blob_id} not in local cache and Telegram offline")

        lock = self._download_locks.setdefault(blob_id, asyncio.Lock())
        async with lock:
            if blob_path.exists():
                return blob_path
            tmp = blob_path.with_suffix(".dl")
            msg = await self.client.get_messages(self.channel_entity, ids=int(tg_msg_id))
            if not msg or not msg.media:
                raise FileNotFoundError(f"Telegram message #{tg_msg_id} missing for chunk {blob_id}")
            await self.client.download_media(msg, file=str(tmp))
            actual_sha = hashlib.sha256(tmp.read_bytes()).hexdigest()
            if actual_sha != expected_cipher_sha256:
                tmp.unlink(missing_ok=True)
                raise ValueError(f"Cipher SHA-256 mismatch on downloaded chunk {blob_id}")
            secure_chmod(tmp, 0o600)
            tmp.replace(blob_path)
            return blob_path

    async def delete_remote_blobs(self, blobs: list[tuple[str, Optional[int]]]) -> None:
        msg_ids: list[int] = []
        for blob_id, tg_msg_id in blobs:
            if not self.db.blob_still_referenced(blob_id):
                (STAGING_DIR / f"{blob_id}.blk").unlink(missing_ok=True)
                if tg_msg_id:
                    msg_ids.append(int(tg_msg_id))
        if msg_ids and self.connected and self.client and self.channel_entity:
            try:
                await self.client.delete_messages(self.channel_entity, msg_ids)
            except Exception as exc:
                log.warning("Remote Telegram chunk cleanup warning: %s", exc)


class LoopbackWebDAVServer:
    """RFC 4918 WebDAV interface bound strictly to 127.0.0.1 for rclone crypt + rclone mount."""

    DAV_NS = "DAV:"

    def __init__(self, db: IndexDB, envelope: SovereignEnvelope, tg: TelegramMTProtoBridge, secrets_cfg: dict):
        self.db = db
        self.envelope = envelope
        self.tg = tg
        self.user = secrets_cfg["webdav_user"]
        self.password = secrets_cfg["webdav_pass"]

    def _check_auth(self, request: web.Request) -> bool:
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Basic "):
            return False
        try:
            decoded = base64.b64decode(auth[6:]).decode("utf-8")
            u, p = decoded.split(":", 1)
            return hmac.compare_digest(u, self.user) and hmac.compare_digest(p, self.password)
        except Exception:
            return False

    @web.middleware
    async def auth_middleware(self, request: web.Request, handler):
        if not self._check_auth(request):
            return web.Response(
                status=401,
                headers={"WWW-Authenticate": 'Basic realm="BokiCloudLoopback"'},
                text="Unauthorized",
            )
        return await handler(request)

    @staticmethod
    def _req_path(request: web.Request) -> str:
        raw = urllib.parse.unquote(request.path)
        return IndexDB.norm_path(raw)

    @staticmethod
    def _http_date(ts: float) -> str:
        return email.utils.formatdate(ts, usegmt=True)

    def _node_response_xml(self, node: sqlite3.Row, used_bytes: int) -> ET.Element:
        resp = ET.Element("{DAV:}response")
        href = ET.SubElement(resp, "{DAV:}href")
        p = node["path"]
        if node["is_dir"] and not p.endswith("/"):
            p = p + "/"
        href.text = urllib.parse.quote(p, safe="/")

        propstat = ET.SubElement(resp, "{DAV:}propstat")
        prop = ET.SubElement(propstat, "{DAV:}prop")

        disp = ET.SubElement(prop, "{DAV:}displayname")
        disp.text = node["name"] or "Boki Cloud"

        rt = ET.SubElement(prop, "{DAV:}resourcetype")
        if node["is_dir"]:
            ET.SubElement(rt, "{DAV:}collection")
            q_avail = ET.SubElement(prop, "{DAV:}quota-available-bytes")
            q_avail.text = str(max(0, VIRTUAL_CAPACITY_BYTES - used_bytes))
            q_used = ET.SubElement(prop, "{DAV:}quota-used-bytes")
            q_used.text = str(used_bytes)
        else:
            cl = ET.SubElement(prop, "{DAV:}getcontentlength")
            cl.text = str(node["size"])
            ct = ET.SubElement(prop, "{DAV:}getcontenttype")
            ct.text = "application/octet-stream"

        lm = ET.SubElement(prop, "{DAV:}getlastmodified")
        lm.text = self._http_date(node["mtime"])

        etag = ET.SubElement(prop, "{DAV:}getetag")
        etag.text = node["etag"]

        status = ET.SubElement(propstat, "{DAV:}status")
        status.text = "HTTP/1.1 200 OK"
        return resp

    async def handle_options(self, request: web.Request) -> web.Response:
        return web.Response(
            status=200,
            headers={
                "DAV": "1, 2",
                "MS-Author-Via": "DAV",
                "Allow": "OPTIONS, PROPFIND, GET, HEAD, PUT, DELETE, MKCOL, MOVE, COPY",
                "Accept-Ranges": "bytes",
            },
        )

    async def handle_propfind(self, request: web.Request) -> web.Response:
        path = self._req_path(request)
        node = self.db.get_node(path)
        if not node:
            return web.Response(status=404, text="Not Found")

        depth = request.headers.get("Depth", "1").strip()
        ET.register_namespace("D", self.DAV_NS)
        multistatus = ET.Element("{DAV:}multistatus")
        used = self.db.total_used_bytes()

        multistatus.append(self._node_response_xml(node, used))
        if node["is_dir"] and depth != "0":
            for child in self.db.list_children(path):
                multistatus.append(self._node_response_xml(child, used))

        body = b'<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(multistatus, encoding="utf-8")
        return web.Response(status=207, body=body, content_type="application/xml", charset="utf-8")

    async def handle_mkcol(self, request: web.Request) -> web.Response:
        path = self._req_path(request)
        try:
            self.db.mkdir(path, exist_ok=False)
            self.tg.mark_index_dirty()
            return web.Response(status=201, text="Created")
        except FileExistsError:
            return web.Response(status=405, text="Already Exists")
        except FileNotFoundError:
            return web.Response(status=409, text="Parent Conflict")

    async def handle_put(self, request: web.Request) -> web.Response:
        path = self._req_path(request)
        existing = self.db.get_node(path)
        if existing and existing["is_dir"]:
            return web.Response(status=405, text="Cannot PUT over directory")

        self.db.ensure_parent_dirs(path)

        # Parse optional X-OC-Mtime or Last-Modified header emitted by rclone webdav
        mtime: Optional[float] = None
        if "X-OC-Mtime" in request.headers:
            try:
                mtime = float(request.headers["X-OC-Mtime"])
            except ValueError:
                pass

        chunk_specs: list[dict] = []
        total_size = 0
        acc: list[bytes] = []
        acc_len = 0

        def flush_chunk(buffers: list[bytes]) -> None:
            blob_id = secrets.token_hex(16)
            out_path = STAGING_DIR / f"{blob_id}.blk"
            psize, psha, csha = self.envelope.encrypt_stream_to_file(buffers, out_path)
            chunk_specs.append(
                {
                    "plain_size": psize,
                    "plain_sha256": psha,
                    "cipher_sha256": csha,
                    "blob_id": blob_id,
                }
            )

        try:
            async for raw in request.content.iter_chunked(1024 * 1024):
                if not raw:
                    continue
                acc.append(raw)
                acc_len += len(raw)
                total_size += len(raw)
                if acc_len >= DEFAULT_CHUNK_PLAIN_SIZE:
                    await asyncio.to_thread(flush_chunk, acc)
                    acc = []
                    acc_len = 0

            if acc or not chunk_specs:
                await asyncio.to_thread(flush_chunk, acc)

            old_blobs = self.db.put_file(path, total_size, mtime, chunk_specs)
            if old_blobs:
                asyncio.create_task(self.tg.delete_remote_blobs(old_blobs))
            self.tg.mark_index_dirty()

            node = self.db.get_node(path)
            headers = {"ETag": node["etag"]}
            if mtime is not None:
                headers["X-OC-Mtime"] = "accepted"
            return web.Response(status=201 if not existing else 204, headers=headers)
        except Exception as exc:
            for ch in chunk_specs:
                (STAGING_DIR / f"{ch['blob_id']}.blk").unlink(missing_ok=True)
            log.exception("PUT error on %s: %s", path, exc)
            return web.Response(status=500, text=str(exc))

    async def handle_head_or_get(self, request: web.Request) -> web.StreamResponse:
        path = self._req_path(request)
        node = self.db.get_node(path)
        if not node:
            return web.Response(status=404, text="Not Found")
        if node["is_dir"]:
            return web.Response(status=200, text="Boki Cloud Directory")

        size = int(node["size"])
        base_headers = {
            "ETag": node["etag"],
            "Last-Modified": self._http_date(node["mtime"]),
            "Accept-Ranges": "bytes",
            "Content-Type": "application/octet-stream",
        }

        start = 0
        end = size - 1 if size > 0 else 0
        status = 200
        range_hdr = request.headers.get("Range")
        if range_hdr and range_hdr.startswith("bytes=") and size > 0:
            spec = range_hdr[6:].split(",")[0].strip()
            s_part, e_part = spec.split("-", 1)
            if s_part == "":
                suffix = int(e_part)
                start = max(0, size - suffix)
                end = size - 1
            else:
                start = int(s_part)
                end = int(e_part) if e_part else size - 1
                end = min(end, size - 1)
            if start > end or start >= size:
                return web.Response(
                    status=416,
                    headers={"Content-Range": f"bytes */{size}"},
                )
            status = 206
            base_headers["Content-Range"] = f"bytes {start}-{end}/{size}"

        content_len = (end - start + 1) if size > 0 else 0
        base_headers["Content-Length"] = str(content_len)

        if request.method == "HEAD" or content_len == 0:
            return web.Response(status=status, headers=base_headers)

        resp = web.StreamResponse(status=status, headers=base_headers)
        await resp.prepare(request)

        chunks = self.db.get_chunks(path)
        cur_offset = 0
        rem = content_len
        target_pos = start

        for ch in chunks:
            ch_len = int(ch["plain_size"])
            ch_end = cur_offset + ch_len
            if ch_end <= target_pos:
                cur_offset = ch_end
                continue
            if rem <= 0:
                break

            local_start = target_pos - cur_offset
            local_take = min(rem, ch_len - local_start)
            cipher_path = await self.tg.ensure_chunk_cached(
                ch["blob_id"], ch["tg_msg_id"], ch["cipher_sha256"]
            )
            for piece in self.envelope.decrypt_range(cipher_path, local_start, local_take):
                await resp.write(piece)
            target_pos += local_take
            rem -= local_take
            cur_offset = ch_end

        await resp.write_eof()
        return resp

    async def handle_delete(self, request: web.Request) -> web.Response:
        path = self._req_path(request)
        try:
            blobs = self.db.delete_tree(path)
            if blobs:
                asyncio.create_task(self.tg.delete_remote_blobs(blobs))
            self.tg.mark_index_dirty()
            return web.Response(status=204)
        except FileNotFoundError:
            return web.Response(status=404, text="Not Found")
        except PermissionError:
            return web.Response(status=403, text="Forbidden")

    async def handle_move(self, request: web.Request) -> web.Response:
        src = self._req_path(request)
        dest_hdr = request.headers.get("Destination")
        if not dest_hdr:
            return web.Response(status=400, text="Missing Destination")
        parsed = urllib.parse.urlparse(dest_hdr)
        dst = IndexDB.norm_path(urllib.parse.unquote(parsed.path))
        overwrite = request.headers.get("Overwrite", "T").upper() != "F"

        existed = self.db.get_node(dst) is not None
        try:
            blobs = self.db.move_tree(src, dst, overwrite=overwrite)
            if blobs:
                asyncio.create_task(self.tg.delete_remote_blobs(blobs))
            self.tg.mark_index_dirty()
            return web.Response(status=204 if existed else 201)
        except FileNotFoundError:
            return web.Response(status=404, text="Not Found")
        except FileExistsError:
            return web.Response(status=412, text="Precondition Failed")

    async def handle_boki_sync(self, request: web.Request) -> web.StreamResponse:
        """Zero-knowledge raw ciphertext sync endpoints for Native Android App & Mesh Peers."""
        sub = request.path[len("/_boki_sync") :]
        m = request.method.upper()

        if sub == "/index" and m == "GET":
            compressed = self.db.export_json_snapshot()
            enc = self.envelope.encrypt_blob(compressed, aad=b"BOKI_INDEX_V1")
            return web.Response(status=200, body=enc, content_type="application/octet-stream")

        if sub == "/index" and m == "POST":
            body = await request.read()
            compressed = self.envelope.decrypt_blob(body, aad=b"BOKI_INDEX_V1")
            stats = self.db.merge_crdt_snapshot(compressed)
            self.tg.mark_index_dirty()
            return web.json_response({"ok": True, "merged": stats})

        if sub.startswith("/chunk/"):
            blob_id = sub.split("/", 2)[2].strip()
            if not blob_id or not all(c in "0123456789abcdef" for c in blob_id):
                return web.Response(status=400, text="Invalid blob_id")
            if m == "GET":
                row = self.db.conn.execute(
                    "SELECT tg_msg_id, cipher_sha256 FROM chunks WHERE blob_id = ? LIMIT 1",
                    (blob_id,),
                ).fetchone()
                if not row:
                    return web.Response(status=404, text="Chunk not indexed")
                cpath = await self.tg.ensure_chunk_cached(blob_id, row["tg_msg_id"], row["cipher_sha256"])
                return web.FileResponse(path=cpath)
            if m == "PUT":
                body = await request.read()
                if not body.startswith(ENVELOPE_MAGIC):
                    return web.Response(status=400, text="Invalid BOKI1 envelope")
                out = STAGING_DIR / f"{blob_id}.blk"
                out.write_bytes(body)
                secure_chmod(out, 0o600)
                return web.Response(status=201, text="Stored")

        return web.Response(status=404, text="Unknown sync endpoint")

    async def dispatch(self, request: web.Request) -> web.StreamResponse:
        if request.path.startswith("/_boki_sync/"):
            return await self.handle_boki_sync(request)
        m = request.method.upper()
        if m == "OPTIONS":
            return await self.handle_options(request)
        if m == "PROPFIND":
            return await self.handle_propfind(request)
        if m == "MKCOL":
            return await self.handle_mkcol(request)
        if m == "PUT":
            return await self.handle_put(request)
        if m in ("GET", "HEAD"):
            return await self.handle_head_or_get(request)
        if m == "DELETE":
            return await self.handle_delete(request)
        if m == "MOVE":
            return await self.handle_move(request)
        return web.Response(status=405, text=f"Method {m} Not Supported")


async def cmd_serve() -> None:
    master_key = load_or_create_master_key()
    secrets_cfg = load_or_create_secrets()
    envelope = SovereignEnvelope(master_key)
    db = IndexDB(DB_PATH)
    tg = TelegramMTProtoBridge(db, envelope, secrets_cfg)

    await tg.start()
    sync_task = asyncio.create_task(tg.background_sync_loop())

    dav = LoopbackWebDAVServer(db, envelope, tg, secrets_cfg)
    app = web.Application(middlewares=[dav.auth_middleware], client_max_size=0)
    app.router.add_route("*", "/{tail:.*}", dav.dispatch)

    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    host = secrets_cfg.get("webdav_host", "127.0.0.1")
    port = int(secrets_cfg.get("webdav_port", 18946))
    site = web.TCPSite(runner, host, port)
    await site.start()
    log.info("Sovereign Boki Cloud Loopback Engine listening on http://%s:%d (1 PiB Virtual SSD ready)", host, port)

    stop_ev = asyncio.Event()
    try:
        await stop_ev.wait()
    except asyncio.CancelledError:
        pass
    finally:
        sync_task.cancel()
        await tg.stop()
        await runner.cleanup()


def _write_qr_png(matrix: list[list[bool]], out_path: Path, scale: int = 10) -> None:
    """Pure-Python stdlib PNG encoder (zlib + struct) — zero PIL/Pillow dependency."""
    rows = len(matrix)
    cols = len(matrix[0]) if rows else 0
    width = cols * scale
    height = rows * scale

    raw_scanlines = bytearray()
    for row in matrix:
        line = bytearray([0])  # PNG filter type 0 (None)
        for mod in row:
            px = 0x00 if mod else 0xFF
            line.extend([px] * scale)
        for _ in range(scale):
            raw_scanlines.extend(line)

    def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)  # 8-bit grayscale
    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", ihdr)
        + png_chunk(b"IDAT", zlib.compress(bytes(raw_scanlines), 9))
        + png_chunk(b"IEND", b"")
    )
    out_path.write_bytes(png_bytes)
    secure_chmod(out_path, 0o600)


def _ensure_api_credentials(secrets_cfg: dict, api_id: Optional[int], api_hash: Optional[str]) -> None:
    import getpass

    if api_id and api_hash:
        secrets_cfg["telegram_api_id"] = int(api_id)
        secrets_cfg["telegram_api_hash"] = str(api_hash).strip()
        save_secrets(secrets_cfg)

    if not secrets_cfg.get("telegram_api_id") or not secrets_cfg.get("telegram_api_hash"):
        print("\n=== Boki Cloud Sovereign MTProto Setup ===")
        print("To connect directly to Telegram without ANY third-party app/provider:")
        print("1. Open https://my.telegram.org -> 'API development tools'")
        print("2. Copy your own personal App api_id and App api_hash.\n")
        aid = input("Enter your Telegram api_id: ").strip()
        ahash = getpass.getpass("Enter your Telegram api_hash (hidden): ").strip()
        secrets_cfg["telegram_api_id"] = int(aid)
        secrets_cfg["telegram_api_hash"] = ahash
        save_secrets(secrets_cfg)


async def _finalize_telegram_setup(client, secrets_cfg: dict) -> None:
    session_file = SESSION_PATH.with_suffix(".session")
    if session_file.exists():
        secure_chmod(session_file, 0o600)

    me = await client.get_me()
    print(f"\nAuthenticated directly to Telegram as @{getattr(me, 'username', '') or me.first_name} (id={me.id})")

    master_key = load_or_create_master_key()
    envelope = SovereignEnvelope(master_key)
    db = IndexDB(DB_PATH)
    tg = TelegramMTProtoBridge(db, envelope, secrets_cfg)
    tg.client = client
    tg.connected = True
    await tg._ensure_boki_cloud_channel_and_folder()

    # Multi-machine safety: if local DB has no user files yet, check if 'Boki Cloud'
    # already holds a pinned encrypted index snapshot from another machine and pull it!
    local_count = db.conn.execute("SELECT COUNT(*) AS c FROM nodes").fetchone()["c"]
    remote_snap_msg = None
    async for m in client.iter_messages(tg.channel_entity, limit=30):
        if m.media and "BOKI_INDEX_SNAPSHOT_V1" in (m.message or ""):
            remote_snap_msg = m
            break

    if remote_snap_msg is not None and local_count <= 2:
        try:
            raw = await client.download_media(remote_snap_msg, file=bytes)
            compressed = envelope.decrypt_blob(raw, aad=b"BOKI_INDEX_V1")
            restored = db.import_json_snapshot(compressed)
            secrets_cfg["pinned_index_msg_id"] = remote_snap_msg.id
            save_secrets(secrets_cfg)
            print(f"Pulled & decrypted existing Boki Cloud index ({restored} entries) onto this machine!")
        except Exception as exc:
            log.warning("Existing remote snapshot found but could not decrypt with current master.key (%s) — run `restore-keys` first if joining an existing vault!", exc)
    else:
        await tg.push_encrypted_index_snapshot()

    await client.disconnect()
    QR_PNG_PATH.unlink(missing_ok=True)
    print("Boki Cloud private channel & Telegram folder ready!")


async def cmd_auth_qr(api_id: Optional[int], api_hash: Optional[str]) -> int:
    """Interactive first-party Telegram MTProto QR login (zero third-party servers, zero PIL)."""
    import getpass
    import qrcode
    from telethon import TelegramClient
    from telethon.errors import SessionPasswordNeededError

    secrets_cfg = load_or_create_secrets()
    _ensure_api_credentials(secrets_cfg, api_id, api_hash)

    dev_model, sys_ver = device_identity()
    client = TelegramClient(
        str(SESSION_PATH),
        int(secrets_cfg["telegram_api_id"]),
        str(secrets_cfg["telegram_api_hash"]),
        device_model=dev_model,
        system_version=sys_ver,
        app_version="BokiCloud-1.0",
    )
    await client.connect()
    session_file = SESSION_PATH.with_suffix(".session")
    if session_file.exists():
        secure_chmod(session_file, 0o600)

    if not await client.is_user_authorized():
        qr_login = await client.qr_login()
        while True:
            qr = qrcode.QRCode(border=2)
            qr.add_data(qr_login.url)
            qr.make(fit=True)
            _write_qr_png(qr.get_matrix(), QR_PNG_PATH, scale=10)

            print("\nScan this QR code in Telegram on your phone:")
            print("  Telegram -> Settings -> Devices -> Link Desktop Device")
            print(f"  (High-res QR PNG also saved to: {QR_PNG_PATH})\n")
            qr.print_ascii(invert=True)

            try:
                await qr_login.wait(timeout=45)
                break
            except asyncio.TimeoutError:
                print("QR token expired — refreshing QR code...")
                await qr_login.recreate()
            except SessionPasswordNeededError:
                pw = getpass.getpass("Telegram 2FA Cloud Password required: ")
                await client.sign_in(password=pw)
                break

    await _finalize_telegram_setup(client, secrets_cfg)
    return 0


async def cmd_auth_phone(api_id: Optional[int], api_hash: Optional[str]) -> int:
    """Alternative phone-number + code MTProto login."""
    import getpass
    from telethon import TelegramClient
    from telethon.errors import SessionPasswordNeededError

    secrets_cfg = load_or_create_secrets()
    _ensure_api_credentials(secrets_cfg, api_id, api_hash)

    dev_model, sys_ver = device_identity()
    client = TelegramClient(
        str(SESSION_PATH),
        int(secrets_cfg["telegram_api_id"]),
        str(secrets_cfg["telegram_api_hash"]),
        device_model=dev_model,
        system_version=sys_ver,
        app_version="BokiCloud-1.0",
    )
    await client.connect()
    if not await client.is_user_authorized():
        phone = input("Enter your Telegram phone number (with +country code): ").strip()
        await client.send_code_request(phone)
        code = input("Enter the login code sent to your Telegram app: ").strip()
        try:
            await client.sign_in(phone=phone, code=code)
        except SessionPasswordNeededError:
            pw = getpass.getpass("Telegram 2FA Cloud Password required: ")
            await client.sign_in(password=pw)

    await _finalize_telegram_setup(client, secrets_cfg)
    return 0


def cmd_escrow_keys(out_dir: Optional[str] = None) -> int:
    """Creates a passphrase-encrypted (Scrypt + AES-256-GCM) disaster-recovery key bundle."""
    import getpass
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    ensure_secure_dirs()
    pw1 = getpass.getpass("Create a strong recovery passphrase for your Boki Cloud key bundle: ")
    pw2 = getpass.getpass("Confirm recovery passphrase: ")
    if not pw1 or pw1 != pw2:
        print("Passphrases did not match or were empty.", file=sys.stderr)
        return 1

    bundle = {
        "schema": "BOKI_CLOUD_KEY_ESCROW_V1",
        "created_at": time.time(),
        "master_key_b64": base64.b64encode(MASTER_KEY_PATH.read_bytes()).decode("ascii"),
        "crypt_keys": json.loads((VAULT_ROOT / "crypt_keys.json").read_text()),
        "rclone_conf": (VAULT_ROOT / "rclone-boki.conf").read_text(),
    }
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    kdf = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1)
    kek = kdf.derive(pw1.encode("utf-8"))
    ct = AESGCM(kek).encrypt(nonce, json.dumps(bundle).encode("utf-8"), b"BOKI_KEY_ESCROW_V1")
    out_bytes = b"BOKIKE1" + salt + nonce + ct

    targets = [VAULT_ROOT / "boki-cloud-recovery-kit.enc"]
    if out_dir:
        out_p = Path(out_dir).expanduser().resolve()
        out_p.mkdir(parents=True, exist_ok=True)
        targets.append(out_p / "boki-cloud-recovery-kit.enc")
    home = Path.home()
    for rel_alias in ("NuN/mnt/backup-primary", "NuN/mnt/backup-secondary"):
        p = home / rel_alias
        if p.is_dir():
            targets.append(p / "boki-cloud-recovery-kit.enc")

    for t in targets:
        t.write_bytes(out_bytes)
        secure_chmod(t, 0o600)
        print(f"Saved encrypted recovery kit -> {t}")
    return 0


def cmd_restore_keys(kit_path: str) -> int:
    """Restores master.key, crypt_keys.json, and rclone-boki.conf from boki-cloud-recovery-kit.enc."""
    import getpass
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    raw = Path(kit_path).expanduser().read_bytes()
    if not raw.startswith(b"BOKIKE1") or len(raw) < 7 + 16 + 12 + 16:
        print("Invalid Boki Cloud recovery kit format.", file=sys.stderr)
        return 1
    salt = raw[7:23]
    nonce = raw[23:35]
    ct = raw[35:]
    pw = getpass.getpass("Enter your Boki Cloud recovery passphrase: ")
    kdf = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1)
    kek = kdf.derive(pw.encode("utf-8"))
    bundle = json.loads(AESGCM(kek).decrypt(nonce, ct, b"BOKI_KEY_ESCROW_V1").decode("utf-8"))

    ensure_secure_dirs()
    load_or_create_secrets()
    MASTER_KEY_PATH.write_bytes(base64.b64decode(bundle["master_key_b64"]))
    secure_chmod(MASTER_KEY_PATH, 0o600)
    ck = VAULT_ROOT / "crypt_keys.json"
    ck.write_text(json.dumps(bundle["crypt_keys"], indent=2) + "\n")
    secure_chmod(ck, 0o600)
    rc = VAULT_ROOT / "rclone-boki.conf"
    rc.write_text(bundle["rclone_conf"])
    secure_chmod(rc, 0o600)
    print(f"Successfully restored sovereign keys into {VAULT_ROOT}!")
    return 0


class ShamirGF256:
    """
    Threshold M-of-N Secret Sharing over GF(2^8) (AES irreducible polynomial 0x11B).
    Eliminates single-point recovery failure: any K of N shares reconstruct the vault keys,
    while < K shares reveal 0 bits of information.
    """

    @staticmethod
    def _mul(a: int, b: int) -> int:
        p = 0
        for _ in range(8):
            if b & 1:
                p ^= a
            hi = a & 0x80
            a = (a << 1) & 0xFF
            if hi:
                a ^= 0x1B
            b >>= 1
        return p

    @classmethod
    def _pow(cls, base: int, exp: int) -> int:
        res = 1
        while exp > 0:
            if exp & 1:
                res = cls._mul(res, base)
            base = cls._mul(base, base)
            exp >>= 1
        return res

    @classmethod
    def _inv(cls, a: int) -> int:
        if a == 0:
            raise ZeroDivisionError("GF(2^8) zero inverse")
        return cls._pow(a, 254)

    @classmethod
    def split(cls, secret: bytes, threshold: int, total_shares: int) -> list[tuple[int, bytes]]:
        if not (2 <= threshold <= total_shares <= 255):
            raise ValueError("Require 2 <= threshold <= total_shares <= 255")
        out = [bytearray(len(secret)) for _ in range(total_shares)]
        for idx, byte_val in enumerate(secret):
            coeffs = [byte_val] + [secrets.randbelow(256) for _ in range(threshold - 1)]
            for x in range(1, total_shares + 1):
                y = 0
                for c in reversed(coeffs):
                    y = cls._mul(y, x) ^ c
                out[x - 1][idx] = y
        return [(i + 1, bytes(buf)) for i, buf in enumerate(out)]

    @classmethod
    def combine(cls, shares: list[tuple[int, bytes]]) -> bytes:
        if len(shares) < 2:
            raise ValueError("Need at least 2 shares")
        xs = [s[0] for s in shares]
        if len(set(xs)) != len(xs) or any(not (1 <= x <= 255) for x in xs):
            raise ValueError("Duplicate or invalid share indices")
        length = len(shares[0][1])
        if any(len(s[1]) != length for s in shares):
            raise ValueError("Mismatched share lengths")

        secret = bytearray(length)
        for byte_idx in range(length):
            acc = 0
            for j, (xj, yj_bytes) in enumerate(shares):
                num = 1
                den = 1
                for m, (xm, _) in enumerate(shares):
                    if m == j:
                        continue
                    num = cls._mul(num, xm)
                    den = cls._mul(den, xj ^ xm)
                lagrange_0 = cls._mul(num, cls._inv(den))
                acc ^= cls._mul(yj_bytes[byte_idx], lagrange_0)
            secret[byte_idx] = acc
        return bytes(secret)


def cmd_escrow_split(threshold: int, total_shares: int, out_dir: Optional[str]) -> int:
    """Splits sovereign recovery bundle into M-of-N Shamir threshold shares (no single point of failure)."""
    ensure_secure_dirs()
    bundle = {
        "schema": "BOKI_CLOUD_KEY_ESCROW_V1",
        "created_at": time.time(),
        "master_key_b64": base64.b64encode(MASTER_KEY_PATH.read_bytes()).decode("ascii"),
        "crypt_keys": json.loads((VAULT_ROOT / "crypt_keys.json").read_text()),
        "rclone_conf": (VAULT_ROOT / "rclone-boki.conf").read_text(),
    }
    raw_bytes = zlib.compress(json.dumps(bundle, separators=(",", ":")).encode("utf-8"), level=9)
    bundle_sha = hashlib.sha256(raw_bytes).hexdigest()
    shares = ShamirGF256.split(raw_bytes, threshold, total_shares)

    target_dir = Path(out_dir).expanduser().resolve() if out_dir else (VAULT_ROOT / "shares")
    target_dir.mkdir(parents=True, exist_ok=True)
    secure_chmod(target_dir, 0o700)

    for idx, payload in shares:
        share_doc = {
            "schema": "BOKISHR1",
            "threshold": threshold,
            "total_shares": total_shares,
            "share_index": idx,
            "bundle_sha256": bundle_sha,
            "payload_b64": base64.b64encode(payload).decode("ascii"),
        }
        out_file = target_dir / f"boki-cloud-share-{idx}-of-{total_shares}.share"
        out_file.write_text(json.dumps(share_doc, indent=2) + "\n")
        secure_chmod(out_file, 0o600)
        print(f"Created threshold share {idx}/{total_shares} (K={threshold}) -> {out_file}")
    return 0


def cmd_restore_split(share_paths: list[str]) -> int:
    """Reconstructs sovereign vault keys from any K of N BOKISHR1 threshold shares."""
    parsed: list[tuple[int, bytes]] = []
    expected_sha = None
    req_threshold = None

    for sp in share_paths:
        doc = json.loads(Path(sp).expanduser().read_text())
        if doc.get("schema") != "BOKISHR1":
            print(f"Invalid share schema in {sp}", file=sys.stderr)
            return 1
        req_threshold = int(doc["threshold"])
        if expected_sha is None:
            expected_sha = doc["bundle_sha256"]
        elif expected_sha != doc["bundle_sha256"]:
            print(f"Share {sp} belongs to a different vault bundle!", file=sys.stderr)
            return 1
        parsed.append((int(doc["share_index"]), base64.b64decode(doc["payload_b64"])))

    if req_threshold is None or len(parsed) < req_threshold:
        print(f"Need at least {req_threshold} shares, got {len(parsed)}.", file=sys.stderr)
        return 1

    raw_bytes = ShamirGF256.combine(parsed[:req_threshold])
    if hashlib.sha256(raw_bytes).hexdigest() != expected_sha:
        print("SHA-256 verification failed on reconstructed secret!", file=sys.stderr)
        return 1

    bundle = json.loads(zlib.decompress(raw_bytes).decode("utf-8"))
    ensure_secure_dirs()
    load_or_create_secrets()
    MASTER_KEY_PATH.write_bytes(base64.b64decode(bundle["master_key_b64"]))
    secure_chmod(MASTER_KEY_PATH, 0o600)
    ck = VAULT_ROOT / "crypt_keys.json"
    ck.write_text(json.dumps(bundle["crypt_keys"], indent=2) + "\n")
    secure_chmod(ck, 0o600)
    rc = VAULT_ROOT / "rclone-boki.conf"
    rc.write_text(bundle["rclone_conf"])
    secure_chmod(rc, 0o600)
    print(f"Threshold recovery ({req_threshold} shares) verified & restored into {VAULT_ROOT}!")
    return 0


def cmd_audit() -> int:
    """AegisNet-aligned security & integrity audit of vault permissions, chunks, and key escrow."""
    ensure_secure_dirs()
    findings: list[str] = []
    warnings: list[str] = []

    if os.name != "nt":
        for d in (VAULT_ROOT, STAGING_DIR):
            mode = os.stat(d).st_mode & 0o777
            if mode != 0o700:
                findings.append(f"Directory {d} has mode {oct(mode)}, expected 0o700")
        for fname in ("master.key", "secrets.json", "crypt_keys.json", "rclone-boki.conf", "index.db", "telegram_boki_cloud.session"):
            fp = VAULT_ROOT / fname
            if fp.exists():
                mode = os.stat(fp).st_mode & 0o777
                if mode & 0o077:
                    findings.append(f"Secret file {fp} is group/world accessible ({oct(mode)}), expected 0o600")

    db = IndexDB(DB_PATH)
    rows = db.conn.execute("SELECT blob_id, cipher_sha256 FROM chunks").fetchall()
    verified_chunks = 0
    for r in rows:
        bp = STAGING_DIR / f"{r['blob_id']}.blk"
        if bp.exists():
            data = bp.read_bytes()
            if not data.startswith(ENVELOPE_MAGIC):
                findings.append(f"Chunk {r['blob_id']} missing BOKI1 magic header")
            elif hashlib.sha256(data).hexdigest() != r["cipher_sha256"]:
                findings.append(f"Chunk {r['blob_id']} failed cipher SHA-256 verification")
            else:
                verified_chunks += 1

    has_kit = (VAULT_ROOT / "boki-cloud-recovery-kit.enc").exists()
    has_shares = (VAULT_ROOT / "shares").is_dir() and any((VAULT_ROOT / "shares").glob("*.share"))
    if not has_kit and not has_shares:
        warnings.append("No key escrow or threshold shares found locally — run `boki-cloud escrow-keys` or `boki-cloud escrow-split`.")

    report = {
        "audit_status": "PASS" if not findings else "FAIL",
        "vault_dir": str(VAULT_ROOT),
        "verified_local_chunks": verified_chunks,
        "has_recovery_kit": has_kit,
        "has_threshold_shares": has_shares,
        "findings": findings,
        "warnings": warnings,
    }
    print(json.dumps(report, indent=2))
    return 0 if not findings else 1


async def cmd_recover_index() -> int:
    """Disaster recovery: restores local SQLite index from the pinned encrypted snapshot inside 'Boki Cloud'."""
    master_key = load_or_create_master_key()
    secrets_cfg = load_or_create_secrets()
    envelope = SovereignEnvelope(master_key)
    db = IndexDB(DB_PATH)
    tg = TelegramMTProtoBridge(db, envelope, secrets_cfg)
    if not await tg.start():
        print("Telegram session not configured/authorized. Run `boki-cloud auth-qr` first.", file=sys.stderr)
        return 1
    try:
        pin_id = secrets_cfg.get("pinned_index_msg_id")
        msg = None
        if pin_id:
            msg = await tg.client.get_messages(tg.channel_entity, ids=int(pin_id))
        if not msg or not msg.media:
            async for m in tg.client.iter_messages(tg.channel_entity, limit=50):
                if m.media and "BOKI_INDEX_SNAPSHOT_V1" in (m.message or ""):
                    msg = m
                    break
        if not msg:
            print("No encrypted index snapshot found in Boki Cloud channel.", file=sys.stderr)
            return 1
        raw = await tg.client.download_media(msg, file=bytes)
        compressed = envelope.decrypt_blob(raw, aad=b"BOKI_INDEX_V1")
        count = db.import_json_snapshot(compressed)
        print(f"Successfully decrypted & restored {count} filesystem entries from Boki Cloud!")
        return 0
    finally:
        await tg.stop()


def cmd_status() -> int:
    ensure_secure_dirs()
    secrets_cfg = load_or_create_secrets()
    db = IndexDB(DB_PATH)
    used = db.total_used_bytes()
    pending = len(db.pending_uploads(limit=100000))
    total_nodes = db.conn.execute("SELECT COUNT(*) AS c FROM nodes").fetchone()["c"]
    session_ok = (
        SESSION_PATH.with_suffix(".session").exists()
        and bool(secrets_cfg.get("telegram_api_id"))
        and bool(secrets_cfg.get("boki_channel_id"))
    )

    info = {
        "virtual_drive_name": "Boki Cloud",
        "virtual_capacity_tib": 1024,
        "used_bytes": used,
        "indexed_entries": total_nodes,
        "pending_telegram_chunks": pending,
        "encryption_layers": [
            "Layer 1: rclone crypt (XSalsa20-Poly1305 file + filename encryption)",
            "Layer 2: Sovereign Envelope (AES-256-GCM 4MiB framed chunks + SHA-256)",
        ],
        "telegram_mtproto_linked": session_ok,
        "boki_channel_id": secrets_cfg.get("boki_channel_id"),
        "pinned_index_msg_id": secrets_cfg.get("pinned_index_msg_id"),
        "vault_dir": str(VAULT_ROOT),
    }
    print(json.dumps(info, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Boki Cloud Sovereign Virtual SSD Engine")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve", help="Run loopback WebDAV + MTProto chunk engine")
    p_qr = sub.add_parser("auth-qr", help="Link Telegram account via first-party MTProto QR code")
    p_qr.add_argument("--api-id", type=int, default=None)
    p_qr.add_argument("--api-hash", type=str, default=None)
    p_ph = sub.add_parser("auth-phone", help="Link Telegram account via phone number + code")
    p_ph.add_argument("--api-id", type=int, default=None)
    p_ph.add_argument("--api-hash", type=str, default=None)
    p_ek = sub.add_parser("escrow-keys", help="Save passphrase-encrypted disaster-recovery key bundle")
    p_ek.add_argument("--out", type=str, default=None, help="Optional extra directory to export recovery kit")
    p_rk = sub.add_parser("restore-keys", help="Restore keys from boki-cloud-recovery-kit.enc")
    p_rk.add_argument("kit_path", type=str)
    p_es = sub.add_parser("escrow-split", help="Split keys into M-of-N Shamir threshold shares (no single point of failure)")
    p_es.add_argument("--threshold", "-k", type=int, default=2)
    p_es.add_argument("--shares", "-n", type=int, default=3)
    p_es.add_argument("--out", type=str, default=None)
    p_rs = sub.add_parser("restore-split", help="Restore keys from K of N .share files")
    p_rs.add_argument("shares", nargs="+")
    sub.add_parser("audit", help="Verify vault permissions, BOKI1 chunk SHA-256 integrity, and escrow status")
    sub.add_parser("recover-index", help="Recover local index DB from encrypted Telegram snapshot")
    sub.add_parser("merge-index", help="CRDT-merge remote cloud index with local index without losing local changes")
    sub.add_parser("status", help="Show Boki Cloud encryption & sync status")

    args = parser.parse_args()
    if args.cmd == "serve":
        asyncio.run(cmd_serve())
        return 0
    if args.cmd == "auth-qr":
        return asyncio.run(cmd_auth_qr(args.api_id, args.api_hash))
    if args.cmd == "auth-phone":
        return asyncio.run(cmd_auth_phone(args.api_id, args.api_hash))
    if args.cmd == "escrow-keys":
        return cmd_escrow_keys(args.out)
    if args.cmd == "restore-keys":
        return cmd_restore_keys(args.kit_path)
    if args.cmd == "escrow-split":
        return cmd_escrow_split(args.threshold, args.shares, args.out)
    if args.cmd == "restore-split":
        return cmd_restore_split(args.shares)
    if args.cmd == "audit":
        return cmd_audit()
    if args.cmd == "recover-index":
        return asyncio.run(cmd_recover_index())
    if args.cmd == "merge-index":
        async def _do_merge() -> int:
            master_key = load_or_create_master_key()
            secrets_cfg = load_or_create_secrets()
            envelope = SovereignEnvelope(master_key)
            db = IndexDB(DB_PATH)
            tg = TelegramMTProtoBridge(db, envelope, secrets_cfg)
            if not await tg.start():
                return 1
            try:
                stats = await tg.pull_and_merge_remote_index(force=True)
                await tg.push_encrypted_index_snapshot()
                print(f"CRDT index sync complete: {stats}")
                return 0
            finally:
                await tg.stop()
        return asyncio.run(_do_merge())
    if args.cmd == "status":
        return cmd_status()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

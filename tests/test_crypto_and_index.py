#!/usr/bin/env python3
"""Automated unit & cryptographic integrity tests for Boki Cloud."""

import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidTag
import qrcode

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from boki_cloud_engine import IndexDB, SovereignEnvelope, _write_qr_png  # noqa: E402


class BokiCloudCryptoTests(unittest.TestCase):
    def test_multi_frame_encryption_and_random_seek(self) -> None:
        key = os.urandom(32)
        env = SovereignEnvelope(key)
        # 9.2 MiB spans 3 independent 4 MiB AES-256-GCM frames
        payload = os.urandom(9 * 1024 * 1024 + 222_333)
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "chunk.blk"
            psize, psha, _ = env.encrypt_stream_to_file([payload[:3_500_000], payload[3_500_000:]], out)
            self.assertEqual(psize, len(payload))
            self.assertEqual(psha, hashlib.sha256(payload).hexdigest())

            full = b"".join(env.decrypt_range(out, 0, len(payload)))
            self.assertEqual(full, payload)

            # Seek across boundary of Frame 0 -> Frame 1 -> Frame 2
            start = 4 * 1024 * 1024 - 1024
            length = 4 * 1024 * 1024 + 2048
            sliced = b"".join(env.decrypt_range(out, start, length))
            self.assertEqual(sliced, payload[start : start + length])

    def test_tamper_detection_rejects_modified_ciphertext(self) -> None:
        key = os.urandom(32)
        env = SovereignEnvelope(key)
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "tamper.blk"
            env.encrypt_stream_to_file([b"sovereign zero knowledge payload"], out)
            raw = bytearray(out.read_bytes())
            raw[-5] ^= 0xFF
            out.write_bytes(bytes(raw))
            with self.assertRaises(InvalidTag):
                list(env.decrypt_range(out, 0, 32))

    def test_index_tree_move_and_encrypted_snapshot(self) -> None:
        key = os.urandom(32)
        env = SovereignEnvelope(key)
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            db = IndexDB(td_p / "a.db")
            db.mkdir("/vault")
            db.mkdir("/vault/docs")
            db.put_file(
                "/vault/docs/note.md",
                1234,
                None,
                [{"plain_size": 1234, "plain_sha256": "aa", "cipher_sha256": "bb", "blob_id": "deadbeef"}],
            )
            db.move_tree("/vault/docs", "/vault/archive", overwrite=True)
            self.assertIsNone(db.get_node("/vault/docs/note.md"))
            self.assertEqual(db.get_node("/vault/archive/note.md")["size"], 1234)

            enc_snap = env.encrypt_blob(db.export_json_snapshot())
            db2 = IndexDB(td_p / "b.db")
            restored = db2.import_json_snapshot(env.decrypt_blob(enc_snap))
            self.assertEqual(restored, 4)

    def test_pure_python_qr_png_encoder(self) -> None:
        qr = qrcode.QRCode(border=2)
        qr.add_data("tg://login?token=BOKI_CLOUD_TEST")
        qr.make(fit=True)
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "qr.png"
            _write_qr_png(qr.get_matrix(), out, scale=8)
            raw = out.read_bytes()
            self.assertEqual(raw[:8], b"\x89PNG\r\n\x1a\n")


if __name__ == "__main__":
    unittest.main()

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
from boki_cloud_engine import IndexDB, ShamirGF256, SovereignEnvelope, _write_qr_png  # noqa: E402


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

    def test_crdt_multi_writer_commutativity_and_tombstones(self) -> None:
        """Verifies CRDT laws: A ⊔ B == B ⊔ A, idempotence A ⊔ A == A, and causal tombstones."""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # Machine A & Machine B start from shared common state
            db_a = IndexDB(td_p / "node_a.db")
            db_a.mkdir("/vault")
            db_a.mkdir("/vault/kb")
            db_a.put_file(
                "/vault/kb/shared.md",
                100,
                1000.0,
                [{"plain_size": 100, "plain_sha256": "s1", "cipher_sha256": "c1", "blob_id": "blob_s1"}],
            )
            db_a.put_file(
                "/vault/kb/obsolete.md",
                50,
                1000.0,
                [{"plain_size": 50, "plain_sha256": "o1", "cipher_sha256": "co1", "blob_id": "blob_o1"}],
            )

            db_b = IndexDB(td_p / "node_b.db")
            db_b.import_json_snapshot(db_a.export_json_snapshot())

            # Concurrent diverging operations while offline/decoupled:
            # Machine A adds /vault/kb/linux_note.md AND updates shared.md at t=2000.0
            db_a.put_file(
                "/vault/kb/linux_note.md",
                250,
                1500.0,
                [{"plain_size": 250, "plain_sha256": "la", "cipher_sha256": "cla", "blob_id": "blob_la"}],
            )
            db_a.put_file(
                "/vault/kb/shared.md",
                180,
                2000.0,
                [{"plain_size": 180, "plain_sha256": "s2", "cipher_sha256": "c2", "blob_id": "blob_s2"}],
            )

            # Machine B adds /vault/kb/android_note.md AND deletes obsolete.md
            db_b.put_file(
                "/vault/kb/android_note.md",
                310,
                1600.0,
                [{"plain_size": 310, "plain_sha256": "ab", "cipher_sha256": "cab", "blob_id": "blob_ab"}],
            )
            db_b.delete_tree("/vault/kb/obsolete.md")

            snap_a = db_a.export_json_snapshot()
            snap_b = db_b.export_json_snapshot()

            # Merge B into A, and A into B (test commutativity A ⊔ B == B ⊔ A)
            db_a.merge_crdt_snapshot(snap_b)
            db_b.merge_crdt_snapshot(snap_a)
            # Test idempotence (merging again changes 0 items)
            idem = db_a.merge_crdt_snapshot(snap_b)
            self.assertEqual(idem, {"added": 0, "updated": 0, "deleted": 0})

            paths_a = [r["path"] for r in db_a.conn.execute("SELECT path FROM nodes ORDER BY path").fetchall()]
            paths_b = [r["path"] for r in db_b.conn.execute("SELECT path FROM nodes ORDER BY path").fetchall()]
            self.assertEqual(paths_a, paths_b)
            self.assertIn("/vault/kb/linux_note.md", paths_a)
            self.assertIn("/vault/kb/android_note.md", paths_a)
            self.assertNotIn("/vault/kb/obsolete.md", paths_a)
            self.assertEqual(db_a.get_node("/vault/kb/shared.md")["size"], 180)
            self.assertEqual(db_b.get_node("/vault/kb/shared.md")["size"], 180)

    def test_shamir_gf256_threshold_key_recovery(self) -> None:
        secret = os.urandom(64)
        shares = ShamirGF256.split(secret, threshold=3, total_shares=5)
        self.assertEqual(len(shares), 5)

        # Any 3 shares reconstruct the exact secret
        self.assertEqual(ShamirGF256.combine([shares[0], shares[2], shares[4]]), secret)
        self.assertEqual(ShamirGF256.combine([shares[1], shares[3], shares[4]]), secret)

        # Fewer than K (2 of 3) MUST NOT match the secret
        with self.assertRaises(ValueError):
            ShamirGF256.combine([shares[0]])
        bad = ShamirGF256.combine([shares[0], shares[1]])
        self.assertNotEqual(bad, secret)


if __name__ == "__main__":
    unittest.main()

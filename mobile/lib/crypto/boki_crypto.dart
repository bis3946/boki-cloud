import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';
import 'package:crypto/crypto.dart';

/// Constant-time equality check to prevent timing side-channels on MAC/tag verification.
bool constantTimeEquals(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

/// Scrubs sensitive key material from mutable byte buffers.
void wipeBytes(Uint8List buf) {
  buf.fillRange(0, buf.length, 0);
}

/// Sovereign Zero-Knowledge Cryptographic Engine for Boki Cloud Mobile.
/// 100% wire-compatible with Desktop Linux & Windows:
///   - BOKIKE1 Key Escrow (Scrypt N=32768,r=8,p=1 + AES-256-GCM)
///   - BOKI1 Chunk & Index Envelope (AES-256-GCM 4 MiB frames + zlib)
///   - Rclone Crypt Layer 1 (Scrypt N=16384,r=8,p=1 + XSalsa20-Poly1305 64 KiB frames + AES-256-EME base32hex filenames)
class SovereignKeys {
  final Uint8List masterKey; // 32B AES-256-GCM Layer 2 key
  final Uint8List rcloneDataKey; // 32B XSalsa20-Poly1305 key
  final Uint8List rcloneNameKey; // 32B AES-256-EME key
  final Uint8List rcloneNameTweak; // 16B EME tweak
  final String cryptPassword;
  final String cryptSalt;

  const SovereignKeys({
    required this.masterKey,
    required this.rcloneDataKey,
    required this.rcloneNameKey,
    required this.rcloneNameTweak,
    required this.cryptPassword,
    required this.cryptSalt,
  });

  factory SovereignKeys.fromRaw({
    required Uint8List masterKey,
    required String cryptPassword,
    required String cryptSalt,
  }) {
    final saltBytes = cryptSalt.isEmpty
        ? Uint8List.fromList(const [
            0xA8, 0x0D, 0xF4, 0x3A, 0x8F, 0xBD, 0x03, 0x08,
            0xA7, 0xCA, 0xB8, 0x3E, 0x58, 0x1F, 0x86, 0xB1,
          ])
        : Uint8List.fromList(utf8.encode(cryptSalt));
    final derived = ScryptKdf.derive(
      Uint8List.fromList(utf8.encode(cryptPassword)),
      saltBytes,
      N: 16384,
      r: 8,
      p: 1,
      dkLen: 80,
    );
    return SovereignKeys(
      masterKey: Uint8List.fromList(masterKey),
      rcloneDataKey: Uint8List.sublistView(derived, 0, 32),
      rcloneNameKey: Uint8List.sublistView(derived, 32, 64),
      rcloneNameTweak: Uint8List.sublistView(derived, 64, 80),
      cryptPassword: cryptPassword,
      cryptSalt: cryptSalt,
    );
  }

  /// Unlocks a `boki-cloud-recovery-kit.enc` (`BOKIKE1`) bundle using passphrase.
  static SovereignKeys unlockRecoveryKit(Uint8List kitBytes, String passphrase) {
    const magic = [0x42, 0x4F, 0x4B, 0x49, 0x4B, 0x45, 0x31]; // "BOKIKE1"
    if (kitBytes.length < 7 + 16 + 12 + 16) {
      throw const FormatException('Invalid recovery kit length');
    }
    for (var i = 0; i < 7; i++) {
      if (kitBytes[i] != magic[i]) {
        throw const FormatException('Invalid BOKIKE1 magic header');
      }
    }
    final salt = kitBytes.sublist(7, 23);
    final nonce = kitBytes.sublist(23, 35);
    final ctAndTag = kitBytes.sublist(35);

    final kek = ScryptKdf.derive(
      Uint8List.fromList(utf8.encode(passphrase)),
      salt,
      N: 32768,
      r: 8,
      p: 1,
      dkLen: 32,
    );
    final aad = Uint8List.fromList(utf8.encode('BOKI_KEY_ESCROW_V1'));
    final plainBytes = Aes256Gcm.decrypt(kek, nonce, ctAndTag, aad: aad);
    final map = jsonDecode(utf8.decode(plainBytes)) as Map<String, dynamic>;
    final mKey = base64Decode(map['master_key_b64'] as String);
    final ck = map['crypt_keys'] as Map<String, dynamic>;
    return SovereignKeys.fromRaw(
      masterKey: mKey,
      cryptPassword: ck['rclone_crypt_password'] as String,
      cryptSalt: ck['rclone_crypt_salt'] as String,
    );
  }

  Map<String, dynamic> toJson() => {
        'master_key_b64': base64Encode(masterKey),
        'crypt_password': cryptPassword,
        'crypt_salt': cryptSalt,
      };

  factory SovereignKeys.fromJson(Map<String, dynamic> j) => SovereignKeys.fromRaw(
        masterKey: base64Decode(j['master_key_b64'] as String),
        cryptPassword: j['crypt_password'] as String,
        cryptSalt: j['crypt_salt'] as String,
      );

  /// Zeroizes raw key material in memory when locking the vault.
  void dispose() {
    wipeBytes(masterKey);
    wipeBytes(rcloneDataKey);
    wipeBytes(rcloneNameKey);
    wipeBytes(rcloneNameTweak);
  }
}

/// RFC 7914 Scrypt KDF (PBKDF2-HMAC-SHA256 + Salsa20/8 ROMix).
class ScryptKdf {
  static Uint8List derive(
    Uint8List password,
    Uint8List salt, {
    required int N,
    required int r,
    required int p,
    required int dkLen,
  }) {
    if (N <= 1 || (N & (N - 1)) != 0 || r <= 0 || p <= 0 || dkLen <= 0) {
      throw ArgumentError('Invalid Scrypt parameters: N=$N, r=$r, p=$p, dkLen=$dkLen');
    }
    final blockBytes = 128 * r;
    final b = _pbkdf2Sha256(password, salt, 1, p * blockBytes);
    final v = Uint32List(N * 32 * r);
    final xy = Uint32List(64 * r);

    for (var i = 0; i < p; i++) {
      _roMix(b, i * blockBytes, r, N, v, xy);
    }
    return _pbkdf2Sha256(password, b, 1, dkLen);
  }

  static Uint8List _pbkdf2Sha256(Uint8List pw, Uint8List salt, int iterations, int dkLen) {
    final hmac = Hmac(sha256, pw);
    final blocks = (dkLen + 31) ~/ 32;
    final out = Uint8List(blocks * 32);
    final blockInput = Uint8List(salt.length + 4);
    blockInput.setRange(0, salt.length, salt);

    for (var b = 1; b <= blocks; b++) {
      blockInput[salt.length] = (b >> 24) & 0xFF;
      blockInput[salt.length + 1] = (b >> 16) & 0xFF;
      blockInput[salt.length + 2] = (b >> 8) & 0xFF;
      blockInput[salt.length + 3] = b & 0xFF;
      var u = Uint8List.fromList(hmac.convert(blockInput).bytes);
      final t = Uint8List.fromList(u);
      for (var c = 1; c < iterations; c++) {
        u = Uint8List.fromList(hmac.convert(u).bytes);
        for (var k = 0; k < 32; k++) {
          t[k] ^= u[k];
        }
      }
      out.setRange((b - 1) * 32, b * 32, t);
    }
    return Uint8List.sublistView(out, 0, dkLen);
  }

  static void _roMix(Uint8List b, int bOffset, int r, int N, Uint32List v, Uint32List xy) {
    final words = 32 * r;
    final bd = ByteData.sublistView(b, bOffset, bOffset + 128 * r);
    for (var i = 0; i < words; i++) {
      xy[i] = bd.getUint32(i * 4, Endian.little);
    }
    for (var i = 0; i < N; i++) {
      v.setRange(i * words, (i + 1) * words, xy, 0);
      _blockMix(xy, r, words);
    }
    for (var i = 0; i < N; i++) {
      final j = xy[(2 * r - 1) * 16] & (N - 1);
      final vBase = j * words;
      for (var k = 0; k < words; k++) {
        xy[k] ^= v[vBase + k];
      }
      _blockMix(xy, r, words);
    }
    for (var i = 0; i < words; i++) {
      bd.setUint32(i * 4, xy[i], Endian.little);
    }
  }

  static void _blockMix(Uint32List xy, int r, int yOffset) {
    final x = Uint32List(16);
    x.setRange(0, 16, xy, (2 * r - 1) * 16);
    for (var i = 0; i < 2 * r; i++) {
      final base = i * 16;
      for (var k = 0; k < 16; k++) {
        x[k] ^= xy[base + k];
      }
      _salsa20_8(x);
      final dest = yOffset + (i ~/ 2) * 16 + (i.isOdd ? r * 16 : 0);
      xy.setRange(dest, dest + 16, x);
    }
    xy.setRange(0, yOffset, xy, yOffset);
  }

  static int _rotl32(int v, int c) => ((v << c) | ((v & 0xFFFFFFFF) >>> (32 - c))) & 0xFFFFFFFF;

  static void _salsa20_8(Uint32List b) {
    final x = Uint32List.fromList(b);
    for (var i = 0; i < 4; i++) {
      x[4] ^= _rotl32((x[0] + x[12]) & 0xFFFFFFFF, 7);
      x[8] ^= _rotl32((x[4] + x[0]) & 0xFFFFFFFF, 9);
      x[12] ^= _rotl32((x[8] + x[4]) & 0xFFFFFFFF, 13);
      x[0] ^= _rotl32((x[12] + x[8]) & 0xFFFFFFFF, 18);

      x[9] ^= _rotl32((x[5] + x[1]) & 0xFFFFFFFF, 7);
      x[13] ^= _rotl32((x[9] + x[5]) & 0xFFFFFFFF, 9);
      x[1] ^= _rotl32((x[13] + x[9]) & 0xFFFFFFFF, 13);
      x[5] ^= _rotl32((x[1] + x[13]) & 0xFFFFFFFF, 18);

      x[14] ^= _rotl32((x[10] + x[6]) & 0xFFFFFFFF, 7);
      x[2] ^= _rotl32((x[14] + x[10]) & 0xFFFFFFFF, 9);
      x[6] ^= _rotl32((x[2] + x[14]) & 0xFFFFFFFF, 13);
      x[10] ^= _rotl32((x[6] + x[2]) & 0xFFFFFFFF, 18);

      x[3] ^= _rotl32((x[15] + x[11]) & 0xFFFFFFFF, 7);
      x[7] ^= _rotl32((x[3] + x[15]) & 0xFFFFFFFF, 9);
      x[11] ^= _rotl32((x[7] + x[3]) & 0xFFFFFFFF, 13);
      x[15] ^= _rotl32((x[11] + x[7]) & 0xFFFFFFFF, 18);

      x[1] ^= _rotl32((x[0] + x[3]) & 0xFFFFFFFF, 7);
      x[2] ^= _rotl32((x[1] + x[0]) & 0xFFFFFFFF, 9);
      x[3] ^= _rotl32((x[2] + x[1]) & 0xFFFFFFFF, 13);
      x[0] ^= _rotl32((x[3] + x[2]) & 0xFFFFFFFF, 18);

      x[6] ^= _rotl32((x[5] + x[4]) & 0xFFFFFFFF, 7);
      x[7] ^= _rotl32((x[6] + x[5]) & 0xFFFFFFFF, 9);
      x[4] ^= _rotl32((x[7] + x[6]) & 0xFFFFFFFF, 13);
      x[5] ^= _rotl32((x[4] + x[7]) & 0xFFFFFFFF, 18);

      x[11] ^= _rotl32((x[10] + x[9]) & 0xFFFFFFFF, 7);
      x[8] ^= _rotl32((x[11] + x[10]) & 0xFFFFFFFF, 9);
      x[9] ^= _rotl32((x[8] + x[11]) & 0xFFFFFFFF, 13);
      x[10] ^= _rotl32((x[9] + x[8]) & 0xFFFFFFFF, 18);

      x[12] ^= _rotl32((x[15] + x[14]) & 0xFFFFFFFF, 7);
      x[13] ^= _rotl32((x[12] + x[15]) & 0xFFFFFFFF, 9);
      x[14] ^= _rotl32((x[13] + x[12]) & 0xFFFFFFFF, 13);
      x[15] ^= _rotl32((x[14] + x[13]) & 0xFFFFFFFF, 18);
    }
    for (var i = 0; i < 16; i++) {
      b[i] = (b[i] + x[i]) & 0xFFFFFFFF;
    }
  }
}

/// Pure-Dart AES-256 Block Cipher (Encrypt & Decrypt) for GCM and EME modes.
class Aes256Cipher {
  static final Uint8List _sbox = _buildSbox();
  static final Uint8List _invSbox = _buildInvSbox(_sbox);
  static const List<int> _rcon = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
  ];

  final Uint8List _roundKeys;

  Aes256Cipher(Uint8List key) : _roundKeys = _expandKey(key) {
    if (key.length != 32) {
      throw ArgumentError('AES-256 requires a 32-byte key');
    }
  }

  static Uint8List _buildSbox() {
    final p = Uint8List(256);
    final q = Uint8List(256);
    var x = 1;
    for (var i = 0; i < 255; i++) {
      p[i] = x;
      q[x] = i;
      x ^= (x << 1) ^ ((x & 0x80) != 0 ? 0x11B : 0);
    }
    final s = Uint8List(256);
    s[0] = 0x63;
    for (var i = 1; i < 256; i++) {
      final inv = p[(255 - q[i]) % 255];
      var y = inv;
      var res = y ^ 0x63;
      for (var k = 0; k < 4; k++) {
        y = ((y << 1) | (y >>> 7)) & 0xFF;
        res ^= y;
      }
      s[i] = res;
    }
    return s;
  }

  static Uint8List _buildInvSbox(Uint8List sbox) {
    final inv = Uint8List(256);
    for (var i = 0; i < 256; i++) {
      inv[sbox[i]] = i;
    }
    return inv;
  }

  static Uint8List _expandKey(Uint8List key) {
    final w = Uint8List(240); // 15 round keys * 16 bytes
    w.setRange(0, 32, key);
    final temp = Uint8List(4);
    var i = 8;
    while (i < 60) {
      temp.setRange(0, 4, w, (i - 1) * 4);
      if (i % 8 == 0) {
        final t = temp[0];
        temp[0] = _sbox[temp[1]] ^ _rcon[i ~/ 8];
        temp[1] = _sbox[temp[2]];
        temp[2] = _sbox[temp[3]];
        temp[3] = _sbox[t];
      } else if (i % 8 == 4) {
        for (var k = 0; k < 4; k++) {
          temp[k] = _sbox[temp[k]];
        }
      }
      for (var k = 0; k < 4; k++) {
        w[i * 4 + k] = w[(i - 8) * 4 + k] ^ temp[k];
      }
      i++;
    }
    return w;
  }

  static int _xtime(int a) => ((a << 1) ^ ((a & 0x80) != 0 ? 0x1B : 0)) & 0xFF;

  static int _gmul(int a, int b) {
    var p = 0;
    var aa = a;
    var bb = b;
    for (var i = 0; i < 8; i++) {
      if ((bb & 1) != 0) p ^= aa;
      aa = _xtime(aa);
      bb >>>= 1;
    }
    return p;
  }

  Uint8List encryptBlock(Uint8List input) {
    final s = Uint8List.fromList(input);
    for (var i = 0; i < 16; i++) {
      s[i] ^= _roundKeys[i];
    }
    for (var round = 1; round <= 14; round++) {
      // SubBytes
      for (var i = 0; i < 16; i++) {
        s[i] = _sbox[s[i]];
      }
      // ShiftRows
      var t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
      t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
      t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
      // MixColumns
      if (round < 14) {
        for (var c = 0; c < 16; c += 4) {
          final a0 = s[c], a1 = s[c + 1], a2 = s[c + 2], a3 = s[c + 3];
          final sum = a0 ^ a1 ^ a2 ^ a3;
          s[c] ^= sum ^ _xtime(a0 ^ a1);
          s[c + 1] ^= sum ^ _xtime(a1 ^ a2);
          s[c + 2] ^= sum ^ _xtime(a2 ^ a3);
          s[c + 3] ^= sum ^ _xtime(a3 ^ a0);
        }
      }
      // AddRoundKey
      final rkOff = round * 16;
      for (var i = 0; i < 16; i++) {
        s[i] ^= _roundKeys[rkOff + i];
      }
    }
    return s;
  }

  Uint8List decryptBlock(Uint8List input) {
    final s = Uint8List.fromList(input);
    for (var i = 0; i < 16; i++) {
      s[i] ^= _roundKeys[14 * 16 + i];
    }
    for (var round = 13; round >= 0; round--) {
      // InvShiftRows
      var t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
      t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
      t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;
      // InvSubBytes
      for (var i = 0; i < 16; i++) {
        s[i] = _invSbox[s[i]];
      }
      // AddRoundKey
      final rkOff = round * 16;
      for (var i = 0; i < 16; i++) {
        s[i] ^= _roundKeys[rkOff + i];
      }
      // InvMixColumns
      if (round > 0) {
        for (var c = 0; c < 16; c += 4) {
          final a0 = s[c], a1 = s[c + 1], a2 = s[c + 2], a3 = s[c + 3];
          s[c] = _gmul(a0, 0x0e) ^ _gmul(a1, 0x0b) ^ _gmul(a2, 0x0d) ^ _gmul(a3, 0x09);
          s[c + 1] = _gmul(a0, 0x09) ^ _gmul(a1, 0x0e) ^ _gmul(a2, 0x0b) ^ _gmul(a3, 0x0d);
          s[c + 2] = _gmul(a0, 0x0d) ^ _gmul(a1, 0x09) ^ _gmul(a2, 0x0e) ^ _gmul(a3, 0x0b);
          s[c + 3] = _gmul(a0, 0x0b) ^ _gmul(a1, 0x0d) ^ _gmul(a2, 0x09) ^ _gmul(a3, 0x0e);
        }
      }
    }
    return s;
  }
}

/// NIST SP 800-38D AES-256-GCM Authenticated Encryption & Decryption.
class Aes256Gcm {
  static Uint8List encrypt(Uint8List key, Uint8List nonce, Uint8List plaintext, {Uint8List? aad}) {
    if (nonce.length != 12) throw ArgumentError('GCM requires 12-byte nonce');
    final aes = Aes256Cipher(key);
    final h = aes.encryptBlock(Uint8List(16));
    final j0 = Uint8List(16)..setRange(0, 12, nonce)..[15] = 1;

    final ct = _ctr(aes, j0, plaintext);
    final tag = _computeTag(aes, h, j0, aad ?? Uint8List(0), ct);
    final out = Uint8List(ct.length + 16);
    out.setRange(0, ct.length, ct);
    out.setRange(ct.length, out.length, tag);
    return out;
  }

  static Uint8List decrypt(Uint8List key, Uint8List nonce, Uint8List ctAndTag, {Uint8List? aad}) {
    if (nonce.length != 12 || ctAndTag.length < 16) {
      throw const FormatException('Invalid AES-256-GCM parameters');
    }
    final aes = Aes256Cipher(key);
    final h = aes.encryptBlock(Uint8List(16));
    final j0 = Uint8List(16)..setRange(0, 12, nonce)..[15] = 1;

    final ctLen = ctAndTag.length - 16;
    final ct = Uint8List.sublistView(ctAndTag, 0, ctLen);
    final expectedTag = Uint8List.sublistView(ctAndTag, ctLen);
    final actualTag = _computeTag(aes, h, j0, aad ?? Uint8List(0), ct);

    if (!constantTimeEquals(expectedTag, actualTag)) {
      throw const FormatException('AES-256-GCM authentication tag mismatch (wrong passphrase or tampered data)');
    }
    return _ctr(aes, j0, ct);
  }

  static Uint8List _ctr(Aes256Cipher aes, Uint8List j0, Uint8List input) {
    final out = Uint8List(input.length);
    final cb = Uint8List.fromList(j0);
    final bd = ByteData.sublistView(cb);
    var counter = bd.getUint32(12, Endian.big);

    for (var off = 0; off < input.length; off += 16) {
      counter = (counter + 1) & 0xFFFFFFFF;
      bd.setUint32(12, counter, Endian.big);
      final ks = aes.encryptBlock(cb);
      final take = min(16, input.length - off);
      for (var i = 0; i < take; i++) {
        out[off + i] = input[off + i] ^ ks[i];
      }
    }
    return out;
  }

  static Uint8List _computeTag(Aes256Cipher aes, Uint8List h, Uint8List j0, Uint8List aad, Uint8List ct) {
    var y = Uint8List(16);
    void absorb(Uint8List data) {
      for (var off = 0; off < data.length; off += 16) {
        final take = min(16, data.length - off);
        for (var i = 0; i < take; i++) {
          y[i] ^= data[off + i];
        }
        y = _gfMul(y, h);
      }
    }

    absorb(aad);
    absorb(ct);
    final lenBlock = Uint8List(16);
    final bd = ByteData.sublistView(lenBlock);
    bd.setUint64(0, aad.length * 8, Endian.big);
    bd.setUint64(8, ct.length * 8, Endian.big);
    for (var i = 0; i < 16; i++) {
      y[i] ^= lenBlock[i];
    }
    y = _gfMul(y, h);

    final s = aes.encryptBlock(j0);
    for (var i = 0; i < 16; i++) {
      y[i] ^= s[i];
    }
    return y;
  }

  static Uint8List _gfMul(Uint8List x, Uint8List y) {
    final z = Uint8List(16);
    final v = Uint8List.fromList(y);
    for (var i = 0; i < 128; i++) {
      if ((x[i >> 3] & (0x80 >> (i & 7))) != 0) {
        for (var k = 0; k < 16; k++) {
          z[k] ^= v[k];
        }
      }
      final lsb = (v[15] & 1) != 0;
      for (var k = 15; k > 0; k--) {
        v[k] = (v[k] >>> 1) | ((v[k - 1] & 1) << 7);
      }
      v[0] >>>= 1;
      if (lsb) v[0] ^= 0xE1;
    }
    return z;
  }
}

/// Rclone Crypt Standard Filename Encryption (IEEE P1619.2 AES-256-EME + lowercase base32hex).
class RcloneFilenameCipher {
  static const String _b32HexAlphabet = '0123456789abcdefghijklmnopqrstuv';

  static String decryptSegment(SovereignKeys keys, String encSegment) {
    if (encSegment.isEmpty) return '';
    final raw = _base32HexDecode(encSegment.toLowerCase());
    if (raw.isEmpty || raw.length % 16 != 0) {
      throw FormatException('Invalid encrypted filename block length: $encSegment');
    }
    final aes = Aes256Cipher(keys.rcloneNameKey);
    final plainPadded = _emeTransform(aes, keys.rcloneNameTweak, raw, decrypt: true);
    // Remove PKCS#7 padding
    final padLen = plainPadded.last;
    if (padLen < 1 || padLen > 16 || padLen > plainPadded.length) {
      throw const FormatException('Invalid PKCS7 filename padding');
    }
    for (var i = plainPadded.length - padLen; i < plainPadded.length; i++) {
      if (plainPadded[i] != padLen) {
        throw const FormatException('Corrupt PKCS7 filename padding');
      }
    }
    return utf8.decode(Uint8List.sublistView(plainPadded, 0, plainPadded.length - padLen));
  }

  static String encryptSegment(SovereignKeys keys, String plainSegment) {
    if (plainSegment.isEmpty) return '';
    final utf = utf8.encode(plainSegment);
    final padLen = 16 - (utf.length % 16);
    final padded = Uint8List(utf.length + padLen);
    padded.setRange(0, utf.length, utf);
    for (var i = utf.length; i < padded.length; i++) {
      padded[i] = padLen;
    }
    final aes = Aes256Cipher(keys.rcloneNameKey);
    final ct = _emeTransform(aes, keys.rcloneNameTweak, padded, decrypt: false);
    return _base32HexEncode(ct);
  }

  static String decryptPath(SovereignKeys keys, String vaultPath) {
    var rel = vaultPath;
    if (rel == '/' || rel == '/vault' || rel == '/vault/') return '/';
    if (rel.startsWith('/vault/')) rel = rel.substring(7);
    final parts = rel.split('/').where((s) => s.isNotEmpty).map((s) => decryptSegment(keys, s)).toList();
    return '/${parts.join('/')}';
  }

  static Uint8List _multByTwo(Uint8List block) {
    final out = Uint8List(16);
    final msb = (block[15] & 0x80) != 0;
    out[0] = (block[0] << 1) & 0xFF;
    if (msb) out[0] ^= 0x87;
    for (var j = 1; j < 16; j++) {
      out[j] = ((block[j] << 1) | (block[j - 1] >>> 7)) & 0xFF;
    }
    return out;
  }

  static Uint8List _emeTransform(Aes256Cipher aes, Uint8List tweak, Uint8List input, {required bool decrypt}) {
    final m = input.length ~/ 16;
    final lTable = <Uint8List>[];
    var li = aes.encryptBlock(Uint8List(16));
    for (var i = 0; i < m; i++) {
      li = _multByTwo(li);
      lTable.add(li);
    }

    final cView = Uint8List(input.length);
    for (var j = 0; j < m; j++) {
      final pj = Uint8List.sublistView(input, j * 16, (j + 1) * 16);
      final ppj = Uint8List(16);
      for (var k = 0; k < 16; k++) {
        ppj[k] = pj[k] ^ lTable[j][k];
      }
      final pppj = decrypt ? aes.decryptBlock(ppj) : aes.encryptBlock(ppj);
      cView.setRange(j * 16, (j + 1) * 16, pppj);
    }

    final mp = Uint8List.fromList(tweak);
    for (var j = 0; j < m; j++) {
      for (var k = 0; k < 16; k++) {
        mp[k] ^= cView[j * 16 + k];
      }
    }
    final mc = decrypt ? aes.decryptBlock(mp) : aes.encryptBlock(mp);
    final mMask = Uint8List(16);
    for (var k = 0; k < 16; k++) {
      mMask[k] = mp[k] ^ mc[k];
    }

    var mask = mMask;
    for (var j = 1; j < m; j++) {
      mask = _multByTwo(mask);
      for (var k = 0; k < 16; k++) {
        cView[j * 16 + k] ^= mask[k];
      }
    }

    final ccc0 = Uint8List.fromList(mc);
    for (var k = 0; k < 16; k++) {
      ccc0[k] ^= tweak[k];
    }
    for (var j = 1; j < m; j++) {
      for (var k = 0; k < 16; k++) {
        ccc0[k] ^= cView[j * 16 + k];
      }
    }
    cView.setRange(0, 16, ccc0);

    final out = Uint8List(input.length);
    for (var j = 0; j < m; j++) {
      final blk = Uint8List.sublistView(cView, j * 16, (j + 1) * 16);
      final dec = decrypt ? aes.decryptBlock(blk) : aes.encryptBlock(blk);
      for (var k = 0; k < 16; k++) {
        out[j * 16 + k] = dec[k] ^ lTable[j][k];
      }
    }
    return out;
  }

  static String _base32HexEncode(Uint8List bytes) {
    final sb = StringBuffer();
    var buffer = 0;
    var bitsLeft = 0;
    for (final b in bytes) {
      buffer = (buffer << 8) | b;
      bitsLeft += 8;
      while (bitsLeft >= 5) {
        bitsLeft -= 5;
        sb.write(_b32HexAlphabet[(buffer >>> bitsLeft) & 0x1F]);
      }
    }
    if (bitsLeft > 0) {
      sb.write(_b32HexAlphabet[(buffer << (5 - bitsLeft)) & 0x1F]);
    }
    return sb.toString();
  }

  static Uint8List _base32HexDecode(String s) {
    final out = <int>[];
    var buffer = 0;
    var bitsLeft = 0;
    for (var i = 0; i < s.length; i++) {
      final ch = s[i];
      if (ch == '=') break;
      final idx = _b32HexAlphabet.indexOf(ch);
      if (idx < 0) throw FormatException('Invalid base32hex character: $ch');
      buffer = (buffer << 5) | idx;
      bitsLeft += 5;
      if (bitsLeft >= 8) {
        bitsLeft -= 8;
        out.add((buffer >>> bitsLeft) & 0xFF);
      }
    }
    return Uint8List.fromList(out);
  }
}

/// NaCl XSalsa20-Poly1305 Secretbox (`RCLONE\x00\x00` Layer 1 File Stream Cipher).
class RcloneStreamCipher {
  static const List<int> _magic = [0x52, 0x43, 0x4C, 0x4F, 0x4E, 0x45, 0x00, 0x00]; // "RCLONE\x00\x00"
  static const int _blockPlain = 64 * 1024;
  static const int _blockCipher = 16 + _blockPlain; // 16B Poly1305 tag + data
  static final BigInt _p1305 = (BigInt.one << 130) - BigInt.from(5);

  static Uint8List decryptFile(SovereignKeys keys, Uint8List rcloneStream) {
    if (rcloneStream.length < 32) {
      throw const FormatException('Rclone stream shorter than 32-byte header');
    }
    for (var i = 0; i < 8; i++) {
      if (rcloneStream[i] != _magic[i]) {
        throw const FormatException('Invalid RCLONE stream header');
      }
    }
    final nonce = Uint8List.fromList(rcloneStream.sublist(8, 32));
    final out = BytesBuilder(copy: false);
    var offset = 32;
    while (offset < rcloneStream.length) {
      final take = min(_blockCipher, rcloneStream.length - offset);
      final box = Uint8List.sublistView(rcloneStream, offset, offset + take);
      out.add(_secretboxOpen(keys.rcloneDataKey, nonce, box));
      _incrementNonce(nonce);
      offset += take;
    }
    return out.takeBytes();
  }

  static Uint8List encryptFile(SovereignKeys keys, Uint8List plainBytes) {
    final rng = Random.secure();
    final initialNonce = Uint8List.fromList(List<int>.generate(24, (_) => rng.nextInt(256)));
    final nonce = Uint8List.fromList(initialNonce);
    final out = BytesBuilder(copy: false);
    out.add(_magic);
    out.add(initialNonce);

    var offset = 0;
    while (offset < plainBytes.length) {
      final take = min(_blockPlain, plainBytes.length - offset);
      final chunk = Uint8List.sublistView(plainBytes, offset, offset + take);
      out.add(_secretboxSeal(keys.rcloneDataKey, nonce, chunk));
      _incrementNonce(nonce);
      offset += take;
    }
    return out.takeBytes();
  }

  static void _incrementNonce(Uint8List nonce) {
    for (var i = 0; i < 24; i++) {
      final next = (nonce[i] + 1) & 0xFF;
      nonce[i] = next;
      if (next != 0) break;
    }
  }

  static Uint8List _secretboxSeal(Uint8List key32, Uint8List nonce24, Uint8List msg) {
    final subKey = _hSalsa20(key32, Uint8List.sublistView(nonce24, 0, 16));
    final shortNonce = Uint8List.sublistView(nonce24, 16, 24);
    final firstBlock = _salsa20Block(subKey, shortNonce, 0);
    final polyKey = Uint8List.sublistView(firstBlock, 0, 32);

    final ct = Uint8List(msg.length);
    // First 32 bytes of msg XOR with bytes 32..64 of block 0
    final firstTake = min(32, msg.length);
    for (var i = 0; i < firstTake; i++) {
      ct[i] = msg[i] ^ firstBlock[32 + i];
    }
    var pos = firstTake;
    var counter = 1;
    while (pos < msg.length) {
      final ks = _salsa20Block(subKey, shortNonce, counter++);
      final take = min(64, msg.length - pos);
      for (var i = 0; i < take; i++) {
        ct[pos + i] = msg[pos + i] ^ ks[i];
      }
      pos += take;
    }

    final tag = _poly1305Mac(polyKey, ct);
    final res = Uint8List(16 + ct.length);
    res.setRange(0, 16, tag);
    res.setRange(16, res.length, ct);
    return res;
  }

  static Uint8List _secretboxOpen(Uint8List key32, Uint8List nonce24, Uint8List box) {
    if (box.length < 16) throw const FormatException('Truncated XSalsa20-Poly1305 box');
    final tag = Uint8List.sublistView(box, 0, 16);
    final ct = Uint8List.sublistView(box, 16);

    final subKey = _hSalsa20(key32, Uint8List.sublistView(nonce24, 0, 16));
    final shortNonce = Uint8List.sublistView(nonce24, 16, 24);
    final firstBlock = _salsa20Block(subKey, shortNonce, 0);
    final polyKey = Uint8List.sublistView(firstBlock, 0, 32);

    final actualTag = _poly1305Mac(polyKey, ct);
    var diff = 0;
    for (var i = 0; i < 16; i++) {
      diff |= tag[i] ^ actualTag[i];
    }
    if (diff != 0) {
      throw const FormatException('XSalsa20-Poly1305 MAC verification failed');
    }

    final pt = Uint8List(ct.length);
    final firstTake = min(32, ct.length);
    for (var i = 0; i < firstTake; i++) {
      pt[i] = ct[i] ^ firstBlock[32 + i];
    }
    var pos = firstTake;
    var counter = 1;
    while (pos < ct.length) {
      final ks = _salsa20Block(subKey, shortNonce, counter++);
      final take = min(64, ct.length - pos);
      for (var i = 0; i < take; i++) {
        pt[pos + i] = ct[pos + i] ^ ks[i];
      }
      pos += take;
    }
    return pt;
  }

  static int _rotl32(int v, int c) => ((v << c) | ((v & 0xFFFFFFFF) >>> (32 - c))) & 0xFFFFFFFF;

  static void _salsa20Core(Uint32List x) {
    for (var i = 0; i < 10; i++) {
      x[4] ^= _rotl32((x[0] + x[12]) & 0xFFFFFFFF, 7);
      x[8] ^= _rotl32((x[4] + x[0]) & 0xFFFFFFFF, 9);
      x[12] ^= _rotl32((x[8] + x[4]) & 0xFFFFFFFF, 13);
      x[0] ^= _rotl32((x[12] + x[8]) & 0xFFFFFFFF, 18);

      x[9] ^= _rotl32((x[5] + x[1]) & 0xFFFFFFFF, 7);
      x[13] ^= _rotl32((x[9] + x[5]) & 0xFFFFFFFF, 9);
      x[1] ^= _rotl32((x[13] + x[9]) & 0xFFFFFFFF, 13);
      x[5] ^= _rotl32((x[1] + x[13]) & 0xFFFFFFFF, 18);

      x[14] ^= _rotl32((x[10] + x[6]) & 0xFFFFFFFF, 7);
      x[2] ^= _rotl32((x[14] + x[10]) & 0xFFFFFFFF, 9);
      x[6] ^= _rotl32((x[2] + x[14]) & 0xFFFFFFFF, 13);
      x[10] ^= _rotl32((x[6] + x[2]) & 0xFFFFFFFF, 18);

      x[3] ^= _rotl32((x[15] + x[11]) & 0xFFFFFFFF, 7);
      x[7] ^= _rotl32((x[3] + x[15]) & 0xFFFFFFFF, 9);
      x[11] ^= _rotl32((x[7] + x[3]) & 0xFFFFFFFF, 13);
      x[15] ^= _rotl32((x[11] + x[7]) & 0xFFFFFFFF, 18);

      x[1] ^= _rotl32((x[0] + x[3]) & 0xFFFFFFFF, 7);
      x[2] ^= _rotl32((x[1] + x[0]) & 0xFFFFFFFF, 9);
      x[3] ^= _rotl32((x[2] + x[1]) & 0xFFFFFFFF, 13);
      x[0] ^= _rotl32((x[3] + x[2]) & 0xFFFFFFFF, 18);

      x[6] ^= _rotl32((x[5] + x[4]) & 0xFFFFFFFF, 7);
      x[7] ^= _rotl32((x[6] + x[5]) & 0xFFFFFFFF, 9);
      x[4] ^= _rotl32((x[7] + x[6]) & 0xFFFFFFFF, 13);
      x[5] ^= _rotl32((x[4] + x[7]) & 0xFFFFFFFF, 18);

      x[11] ^= _rotl32((x[10] + x[9]) & 0xFFFFFFFF, 7);
      x[8] ^= _rotl32((x[11] + x[10]) & 0xFFFFFFFF, 9);
      x[9] ^= _rotl32((x[8] + x[11]) & 0xFFFFFFFF, 13);
      x[10] ^= _rotl32((x[9] + x[8]) & 0xFFFFFFFF, 18);

      x[12] ^= _rotl32((x[15] + x[14]) & 0xFFFFFFFF, 7);
      x[13] ^= _rotl32((x[12] + x[15]) & 0xFFFFFFFF, 9);
      x[14] ^= _rotl32((x[13] + x[12]) & 0xFFFFFFFF, 13);
      x[15] ^= _rotl32((x[14] + x[13]) & 0xFFFFFFFF, 18);
    }
  }

  static Uint8List _hSalsa20(Uint8List key32, Uint8List nonce16) {
    final kbd = ByteData.sublistView(key32);
    final nbd = ByteData.sublistView(nonce16);
    final x = Uint32List(16);
    x[0] = 0x61707865;
    x[5] = 0x3320646e;
    x[10] = 0x79622d32;
    x[15] = 0x6b206574;
    for (var i = 0; i < 4; i++) {
      x[1 + i] = kbd.getUint32(i * 4, Endian.little);
      x[11 + i] = kbd.getUint32(16 + i * 4, Endian.little);
      x[6 + i] = nbd.getUint32(i * 4, Endian.little);
    }
    _salsa20Core(x);
    final out = Uint8List(32);
    final obd = ByteData.sublistView(out);
    const idxs = [0, 5, 10, 15, 6, 7, 8, 9];
    for (var i = 0; i < 8; i++) {
      obd.setUint32(i * 4, x[idxs[i]], Endian.little);
    }
    return out;
  }

  static Uint8List _salsa20Block(Uint8List key32, Uint8List nonce8, int counter) {
    final kbd = ByteData.sublistView(key32);
    final nbd = ByteData.sublistView(nonce8);
    final init = Uint32List(16);
    init[0] = 0x61707865;
    init[5] = 0x3320646e;
    init[10] = 0x79622d32;
    init[15] = 0x6b206574;
    for (var i = 0; i < 4; i++) {
      init[1 + i] = kbd.getUint32(i * 4, Endian.little);
      init[11 + i] = kbd.getUint32(16 + i * 4, Endian.little);
    }
    init[6] = nbd.getUint32(0, Endian.little);
    init[7] = nbd.getUint32(4, Endian.little);
    init[8] = counter & 0xFFFFFFFF;
    init[9] = (counter ~/ 0x100000000) & 0xFFFFFFFF;

    final x = Uint32List.fromList(init);
    _salsa20Core(x);
    final out = Uint8List(64);
    final obd = ByteData.sublistView(out);
    for (var i = 0; i < 16; i++) {
      obd.setUint32(i * 4, (x[i] + init[i]) & 0xFFFFFFFF, Endian.little);
    }
    return out;
  }

  static Uint8List _poly1305Mac(Uint8List key32, Uint8List msg) {
    final rBytes = Uint8List.fromList(key32.sublist(0, 16));
    rBytes[3] &= 15; rBytes[7] &= 15; rBytes[11] &= 15; rBytes[15] &= 15;
    rBytes[4] &= 252; rBytes[8] &= 252; rBytes[12] &= 252;

    BigInt leToBig(Uint8List b) {
      var res = BigInt.zero;
      for (var i = b.length - 1; i >= 0; i--) {
        res = (res << 8) | BigInt.from(b[i]);
      }
      return res;
    }

    final r = leToBig(rBytes);
    final s = leToBig(Uint8List.sublistView(key32, 16, 32));
    var acc = BigInt.zero;

    for (var off = 0; off < msg.length; off += 16) {
      final take = min(16, msg.length - off);
      final block = Uint8List(take + 1);
      block.setRange(0, take, msg, off);
      block[take] = 1;
      acc = ((acc + leToBig(block)) * r) % _p1305;
    }
    acc = (acc + s) & ((BigInt.one << 128) - BigInt.one);

    final tag = Uint8List(16);
    for (var i = 0; i < 16; i++) {
      tag[i] = (acc & BigInt.from(0xFF)).toInt();
      acc >>= 8;
    }
    return tag;
  }
}

/// Layer 2 (`BOKI1`) Sovereign Chunk & Index Envelope.
class BokiEnvelope {
  static const List<int> _magic = [0x42, 0x4F, 0x4B, 0x49, 0x31]; // "BOKI1"
  static const int subBlockPlain = 4 * 1024 * 1024;

  /// Decrypts `BOKI_INDEX_SNAPSHOT_V1` blob into JSON map.
  static Map<String, dynamic> decryptIndexSnapshot(Uint8List masterKey, Uint8List blob) {
    if (blob.length < 5 + 12 + 16) throw const FormatException('Truncated BOKI1 index blob');
    for (var i = 0; i < 5; i++) {
      if (blob[i] != _magic[i]) throw const FormatException('Invalid BOKI1 index magic');
    }
    final nonce = Uint8List.sublistView(blob, 5, 17);
    final ct = Uint8List.sublistView(blob, 17);
    final compressed = Aes256Gcm.decrypt(
      masterKey,
      nonce,
      ct,
      aad: Uint8List.fromList(utf8.encode('BOKI_INDEX_V1')),
    );
    final jsonBytes = zlib.decode(compressed);
    return jsonDecode(utf8.decode(jsonBytes)) as Map<String, dynamic>;
  }

  static Uint8List encryptIndexSnapshot(Uint8List masterKey, Map<String, dynamic> indexPayload) {
    final rng = Random.secure();
    final nonce = Uint8List.fromList(List<int>.generate(12, (_) => rng.nextInt(256)));
    final compressed = Uint8List.fromList(zlib.encode(utf8.encode(jsonEncode(indexPayload))));
    final ct = Aes256Gcm.encrypt(
      masterKey,
      nonce,
      compressed,
      aad: Uint8List.fromList(utf8.encode('BOKI_INDEX_V1')),
    );
    final out = Uint8List(5 + 12 + ct.length);
    out.setRange(0, 5, _magic);
    out.setRange(5, 17, nonce);
    out.setRange(17, out.length, ct);
    return out;
  }

  /// Decrypts a `.blk` BOKI1 multi-frame chunk into Layer-1 (`RCLONE\x00\x00`) bytes.
  static Uint8List decryptChunk(Uint8List masterKey, Uint8List blkBytes) {
    if (blkBytes.length < 9) throw const FormatException('Truncated BOKI1 chunk header');
    for (var i = 0; i < 5; i++) {
      if (blkBytes[i] != _magic[i]) throw const FormatException('Invalid BOKI1 chunk magic');
    }
    final bd = ByteData.sublistView(blkBytes);
    final framePlain = bd.getUint32(5, Endian.big);
    final frameCipher = 12 + framePlain + 16;

    final out = BytesBuilder(copy: false);
    var offset = 9;
    var frameIdx = 0;
    while (offset < blkBytes.length) {
      final take = min(frameCipher, blkBytes.length - offset);
      if (take < 28) throw const FormatException('Truncated BOKI1 frame');
      final nonce = Uint8List.sublistView(blkBytes, offset, offset + 12);
      final ct = Uint8List.sublistView(blkBytes, offset + 12, offset + take);
      final aad = Uint8List(8);
      ByteData.sublistView(aad).setUint64(0, frameIdx, Endian.big);
      out.add(Aes256Gcm.decrypt(masterKey, nonce, ct, aad: aad));
      offset += take;
      frameIdx++;
    }
    return out.takeBytes();
  }

  /// Double-decrypts one or more `.blk` chunks directly into clean plaintext!
  static Uint8List decryptFullFile(SovereignKeys keys, List<Uint8List> blkChunks) {
    final rcloneBuilder = BytesBuilder(copy: false);
    for (final blk in blkChunks) {
      rcloneBuilder.add(decryptChunk(keys.masterKey, blk));
    }
    return RcloneStreamCipher.decryptFile(keys, rcloneBuilder.takeBytes());
  }

  /// Double-encrypts plaintext into a `.blk` BOKI1 chunk (`XSalsa20-Poly1305` -> `AES-256-GCM`).
  static ({Uint8List blkBytes, int layer1Size, String layer1Sha256, String cipherSha256}) encryptFullFile(
    SovereignKeys keys,
    Uint8List plainBytes,
  ) {
    final rng = Random.secure();
    final layer1 = RcloneStreamCipher.encryptFile(keys, plainBytes);
    final layer1Sha = sha256.convert(layer1).toString();

    final out = BytesBuilder(copy: false);
    final hdr = Uint8List(9);
    hdr.setRange(0, 5, _magic);
    ByteData.sublistView(hdr).setUint32(5, subBlockPlain, Endian.big);
    out.add(hdr);

    var offset = 0;
    var frameIdx = 0;
    do {
      final take = min(subBlockPlain, layer1.length - offset);
      final block = Uint8List.sublistView(layer1, offset, offset + take);
      final nonce = Uint8List.fromList(List<int>.generate(12, (_) => rng.nextInt(256)));
      final aad = Uint8List(8);
      ByteData.sublistView(aad).setUint64(0, frameIdx, Endian.big);
      final ct = Aes256Gcm.encrypt(keys.masterKey, nonce, block, aad: aad);
      out.add(nonce);
      out.add(ct);
      offset += take;
      frameIdx++;
    } while (offset < layer1.length);

    final blk = out.takeBytes();
    final cSha = sha256.convert(blk).toString();
    return (blkBytes: blk, layer1Size: layer1.length, layer1Sha256: layer1Sha, cipherSha256: cSha);
  }
}

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:boki_cloud_mobile/crypto/boki_crypto.dart';

Uint8List _hex(String s) {
  final clean = s.replaceAll(RegExp(r'\s+'), '');
  final out = Uint8List(clean.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(clean.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

String _toHex(Uint8List b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

void _assertHex(String label, Uint8List actual, String expectedHex) {
  final got = _toHex(actual);
  final exp = expectedHex.replaceAll(RegExp(r'\s+'), '').toLowerCase();
  if (got != exp) {
    throw StateError('KAT FAILED [$label]:\n  got: $got\n  exp: $exp');
  }
}

void runNistSp80038dGcmKats() {
  // NIST SP 800-38D Test Case 13: K=0^256, IV=0^96, P="", A=""
  final k13 = Uint8List(32);
  final iv13 = Uint8List(12);
  final out13 = Aes256Gcm.encrypt(k13, iv13, Uint8List(0));
  _assertHex('NIST-GCM-Case13-Tag', out13, '530f8afbc74536b9a963b4f1c4cb738b');
  final dec13 = Aes256Gcm.decrypt(k13, iv13, out13);
  if (dec13.isNotEmpty) throw StateError('Case 13 decrypt not empty');

  // NIST SP 800-38D Test Case 14: K=0^256, IV=0^96, P=0^128, A=""
  final out14 = Aes256Gcm.encrypt(k13, iv13, Uint8List(16));
  _assertHex(
    'NIST-GCM-Case14-CT+Tag',
    out14,
    'cea7403d4d606b6e074ec5d3baf39d18'
    'd0d1c8a799996bf0265b98b5d48ab919',
  );
  _assertHex('NIST-GCM-Case14-PT', Aes256Gcm.decrypt(k13, iv13, out14), '00' * 16);

  // NIST SP 800-38D Test Case 15: 256-bit key, 64-byte plaintext, empty AAD
  final k15 = _hex('feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308');
  final iv15 = _hex('cafebabefacedbaddecaf888');
  final p15 = _hex(
    'd9313225f88406e5a55909c5aff5269a'
    '86a7a9531534f7da2e4c303d8a318a72'
    '1c3c0c95956809532fcf0e2449a6b525'
    'b16aedf5aa0de657ba637b391aafd255',
  );
  final out15 = Aes256Gcm.encrypt(k15, iv15, p15);
  _assertHex(
    'NIST-GCM-Case15-CT+Tag',
    out15,
    '522dc1f099567d07f47f37a32a84427d'
    '643a8cdcbfe5c0c97598a2bd2555d1aa'
    '8cb08e48590dbb3da7b08b1056828838'
    'c5f61e6393ba7a0abcc9f662898015ad'
    'b094dac5d93471bdec1a502270e3cc6c',
  );
  _assertHex('NIST-GCM-Case15-PT', Aes256Gcm.decrypt(k15, iv15, out15), _toHex(p15));

  // NIST SP 800-38D Test Case 16: 256-bit key, 60-byte plaintext, 20-byte AAD
  final p16 = _hex(
    'd9313225f88406e5a55909c5aff5269a'
    '86a7a9531534f7da2e4c303d8a318a72'
    '1c3c0c95956809532fcf0e2449a6b525'
    'b16aedf5aa0de657ba637b39',
  );
  final a16 = _hex('feedfacedeadbeeffeedfacedeadbeefabaddad2');
  final out16 = Aes256Gcm.encrypt(k15, iv15, p16, aad: a16);
  _assertHex(
    'NIST-GCM-Case16-CT+Tag',
    out16,
    '522dc1f099567d07f47f37a32a84427d'
    '643a8cdcbfe5c0c97598a2bd2555d1aa'
    '8cb08e48590dbb3da7b08b1056828838'
    'c5f61e6393ba7a0abcc9f662'
    '76fc6ece0f4e1768cddf8853bb2d551b',
  );
  _assertHex('NIST-GCM-Case16-PT', Aes256Gcm.decrypt(k15, iv15, out16, aad: a16), _toHex(p16));

  // Negative tamper test: flipped AAD bit must fail tag verification
  final badAad = Uint8List.fromList(a16)..[0] ^= 0x01;
  var threw = false;
  try {
    Aes256Gcm.decrypt(k15, iv15, out16, aad: badAad);
  } on FormatException {
    threw = true;
  }
  if (!threw) throw StateError('NIST Case 16 failed to reject tampered AAD!');
  stdout.writeln('[KAT PASS] NIST SP 800-38D AES-256-GCM (Cases 13, 14, 15, 16 + AAD Tamper)');
}

void runRfc7914ScryptKats() {
  // RFC 7914 Section 12 Vector 1: P="", S="", N=16, r=1, p=1
  _assertHex(
    'RFC7914-Vec1',
    ScryptKdf.derive(Uint8List(0), Uint8List(0), N: 16, r: 1, p: 1, dkLen: 64),
    '77d6576238657b203b19ca42c18a0497'
    'f16b4844e3074ae8dfdffa3fede21442'
    'fcd0069ded0948f8326a753a0fc81f17'
    'e8d3e0fb2e0d3628cf35e20c38d18906',
  );

  // RFC 7914 Section 12 Vector 2: P="password", S="NaCl", N=1024, r=8, p=16
  _assertHex(
    'RFC7914-Vec2',
    ScryptKdf.derive(
      Uint8List.fromList(utf8.encode('password')),
      Uint8List.fromList(utf8.encode('NaCl')),
      N: 1024,
      r: 8,
      p: 16,
      dkLen: 64,
    ),
    'fdbabe1c9d3472007856e7190d01e9fe'
    '7c6ad7cbc8237830e77376634b373162'
    '2eaf30d92e22a3886ff109279d9830da'
    'c727afb94a83ee6d8360cbdfa2cc0640',
  );

  // RFC 7914 Section 12 Vector 3: P="pleaseletmein", S="SodiumChloride", N=16384, r=8, p=1
  _assertHex(
    'RFC7914-Vec3',
    ScryptKdf.derive(
      Uint8List.fromList(utf8.encode('pleaseletmein')),
      Uint8List.fromList(utf8.encode('SodiumChloride')),
      N: 16384,
      r: 8,
      p: 1,
      dkLen: 64,
    ),
    '7023bdcb3afd7348461c06cd81fd38eb'
    'fda8fbba904f8e3ea9b543f6545da1f2'
    'd5432955613f0fcf62d49705242a9af9'
    'e61e85dc0d651e40dfcf017b45575887',
  );
  stdout.writeln('[KAT PASS] RFC 7914 Scrypt KDF (Vectors 1, 2, 3)');
}

void main() {
  runNistSp80038dGcmKats();
  runRfc7914ScryptKats();

  final masterKey = Uint8List.fromList(List<int>.generate(32, (i) => (i * 7 + 3) & 0xFF));
  final keys = SovereignKeys.fromRaw(
    masterKey: masterKey,
    cryptPassword: 'test-crypt-password-12345',
    cryptSalt: 'test-crypt-salt-67890',
  );
  const seg = 'Boki-Cloud-Knowledge-Base';
  final encSeg = RcloneFilenameCipher.encryptSegment(keys, seg);
  final decSeg = RcloneFilenameCipher.decryptSegment(keys, encSeg);
  if (decSeg != seg) throw StateError('EME mismatch: $decSeg');

  final plain = Uint8List.fromList(List<int>.generate(150 * 1024 + 321, (i) => (i * 13) & 0xFF));
  final enc = BokiEnvelope.encryptFullFile(keys, plain);
  final dec = BokiEnvelope.decryptFullFile(keys, [enc.blkBytes]);
  for (var i = 0; i < plain.length; i++) {
    if (dec[i] != plain[i]) throw StateError('Byte mismatch at $i');
  }
  stdout.writeln('[PASS] Pure-Dart Double-Encryption (AES-256-EME + XSalsa20-Poly1305 + BOKI1 AES-256-GCM) Roundtrip OK!');

  final home = Platform.environment['HOME'] ?? '';
  final vaultDir = Directory('$home/.nun_vault/boki-cloud');
  if (vaultDir.existsSync()) {
    final mKey = File('${vaultDir.path}/master.key').readAsBytesSync();
    final ckJson = jsonDecode(File('${vaultDir.path}/crypt_keys.json').readAsStringSync()) as Map<String, dynamic>;
    final liveKeys = SovereignKeys.fromRaw(
      masterKey: mKey,
      cryptPassword: ckJson['rclone_crypt_password'] as String,
      cryptSalt: ckJson['rclone_crypt_salt'] as String,
    );
    final chunksDir = Directory('${vaultDir.path}/chunks');
    var verifiedCount = 0;
    for (final f in chunksDir.listSync().whereType<File>().where((f) => f.path.endsWith('.blk'))) {
      final pt = BokiEnvelope.decryptFullFile(liveKeys, [f.readAsBytesSync()]);
      verifiedCount++;
      final txt = utf8.decode(pt, allowMalformed: true);
      if (txt.contains('Boki Cloud')) {
        stdout.writeln('[PASS] Live Desktop Rclone + Python .blk Interop OK (${pt.length} bytes)!');
      }
    }
    stdout.writeln('[PASS] Decrypted & AEAD-verified $verifiedCount live Desktop .blk chunks in Dart!');
  }
}

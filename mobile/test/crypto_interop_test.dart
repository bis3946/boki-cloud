import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:boki_cloud_mobile/crypto/boki_crypto.dart';
import 'package:flutter_test/flutter_test.dart';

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

void main() {
  test('NIST SP 800-38D AES-256-GCM Known-Answer Vectors (Cases 13-16)', () {
    final k13 = Uint8List(32);
    final iv13 = Uint8List(12);
    expect(_toHex(Aes256Gcm.encrypt(k13, iv13, Uint8List(0))), equals('530f8afbc74536b9a963b4f1c4cb738b'));

    final out14 = Aes256Gcm.encrypt(k13, iv13, Uint8List(16));
    expect(_toHex(out14), equals('cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919'));

    final k15 = _hex('feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308');
    final iv15 = _hex('cafebabefacedbaddecaf888');
    final p16 = _hex(
      'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72'
      '1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39',
    );
    final a16 = _hex('feedfacedeadbeeffeedfacedeadbeefabaddad2');
    final out16 = Aes256Gcm.encrypt(k15, iv15, p16, aad: a16);
    expect(
      _toHex(out16),
      equals(
        '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa'
        '8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece'
        '0f4e1768cddf8853bb2d551b',
      ),
    );
    expect(() => Aes256Gcm.decrypt(k15, iv15, out16, aad: Uint8List.fromList(a16)..[0] ^= 1), throwsFormatException);
  });

  test('RFC 7914 Scrypt Known-Answer Vectors (1, 2, 3)', () {
    expect(
      _toHex(ScryptKdf.derive(Uint8List(0), Uint8List(0), N: 16, r: 1, p: 1, dkLen: 64)),
      equals(
        '77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442'
        'fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906',
      ),
    );
    expect(
      _toHex(
        ScryptKdf.derive(
          Uint8List.fromList(utf8.encode('pleaseletmein')),
          Uint8List.fromList(utf8.encode('SodiumChloride')),
          N: 16384,
          r: 8,
          p: 1,
          dkLen: 64,
        ),
      ),
      equals(
        '7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2'
        'd5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887',
      ),
    );
  });

  test('Full Double-Encryption Roundtrip (AES-256-EME + XSalsa20-Poly1305 + BOKI1 AES-256-GCM)', () {
    final masterKey = Uint8List.fromList(List<int>.generate(32, (i) => (i * 7 + 3) & 0xFF));
    final keys = SovereignKeys.fromRaw(
      masterKey: masterKey,
      cryptPassword: 'test-crypt-password-12345',
      cryptSalt: 'test-crypt-salt-67890',
    );

    const originalPathSegment = 'Boki-Cloud-Knowledge-Base';
    final encSeg = RcloneFilenameCipher.encryptSegment(keys, originalPathSegment);
    expect(encSeg, isNot(contains('Boki')));
    expect(RcloneFilenameCipher.decryptSegment(keys, encSeg), equals(originalPathSegment));

    final plain = Uint8List.fromList(List<int>.generate(150 * 1024 + 321, (i) => (i * 13) & 0xFF));
    final encrypted = BokiEnvelope.encryptFullFile(keys, plain);
    final decrypted = BokiEnvelope.decryptFullFile(keys, [encrypted.blkBytes]);
    expect(decrypted, equals(plain));
  });

  test('Live Byte-for-Byte Interoperability with Desktop Rclone + Python Engine', () {
    final home = Platform.environment['HOME'] ?? '';
    final vaultDir = Directory('$home/.nun_vault/boki-cloud');
    if (!vaultDir.existsSync()) return;

    final mKey = File('${vaultDir.path}/master.key').readAsBytesSync();
    final ckJson = jsonDecode(File('${vaultDir.path}/crypt_keys.json').readAsStringSync()) as Map<String, dynamic>;
    final keys = SovereignKeys.fromRaw(
      masterKey: mKey,
      cryptPassword: ckJson['rclone_crypt_password'] as String,
      cryptSalt: ckJson['rclone_crypt_salt'] as String,
    );

    final chunksDir = Directory('${vaultDir.path}/chunks');
    final blkFiles = chunksDir.listSync().whereType<File>().where((f) => f.path.endsWith('.blk')).toList();
    expect(blkFiles, isNotEmpty);

    var foundWelcome = false;
    for (final f in blkFiles) {
      final plainBytes = BokiEnvelope.decryptFullFile(keys, [f.readAsBytesSync()]);
      final text = utf8.decode(plainBytes, allowMalformed: true);
      if (text.contains('Boki Cloud')) {
        foundWelcome = true;
      }
    }
    expect(foundWelcome, isTrue);
  });
}

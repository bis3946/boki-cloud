import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:boki_cloud_mobile/crypto/boki_crypto.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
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
      final text = utf8.decode(plainBytes);
      if (text.contains('Boki Cloud')) {
        foundWelcome = true;
      }
    }
    expect(foundWelcome, isTrue);
  });
}

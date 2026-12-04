import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:boki_cloud_mobile/crypto/boki_crypto.dart';

void main() {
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
  stdout.writeln('Pure-Dart Double-Encryption Roundtrip OK!');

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
    for (final f in chunksDir.listSync().whereType<File>().where((f) => f.path.endsWith('.blk'))) {
      final pt = BokiEnvelope.decryptFullFile(liveKeys, [f.readAsBytesSync()]);
      final txt = utf8.decode(pt);
      if (txt.contains('Boki Cloud')) {
        stdout.writeln('Live Desktop Rclone + Python .blk Interop OK (${pt.length} bytes)!');
      }
    }
  }
}

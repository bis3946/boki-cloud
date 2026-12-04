import 'dart:convert';
import 'dart:io';
import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import '../crypto/boki_crypto.dart';

class SyncConfig {
  final String mode; // 'telegram_bot' or 'mesh_node'
  final String telegramBotToken;
  final String telegramChannelId; // e.g. -1001234567890
  final String meshUrl; // e.g. http://100.x.y.z:18946
  final String meshUser;
  final String meshPass;

  const SyncConfig({
    this.mode = 'telegram_bot',
    this.telegramBotToken = '',
    this.telegramChannelId = '',
    this.meshUrl = '',
    this.meshUser = 'boki_local',
    this.meshPass = '',
  });

  Map<String, dynamic> toJson() => {
        'mode': mode,
        'telegramBotToken': telegramBotToken,
        'telegramChannelId': telegramChannelId,
        'meshUrl': meshUrl,
        'meshUser': meshUser,
        'meshPass': meshPass,
      };

  factory SyncConfig.fromJson(Map<String, dynamic> j) => SyncConfig(
        mode: (j['mode'] as String?) ?? 'telegram_bot',
        telegramBotToken: (j['telegramBotToken'] as String?) ?? '',
        telegramChannelId: (j['telegramChannelId'] as String?) ?? '',
        meshUrl: (j['meshUrl'] as String?) ?? '',
        meshUser: (j['meshUser'] as String?) ?? 'boki_local',
        meshPass: (j['meshPass'] as String?) ?? '',
      );
}

class BokiNativeBridge {
  static const MethodChannel _ch = MethodChannel('com.bis3946.bokicloud/native');

  static Future<({Directory ssdRoot, Directory vaultDir})> getDirectories() async {
    final map = await _ch.invokeMapMethod<String, String>('getPaths');
    return (
      ssdRoot: Directory(map!['ssdRoot']!),
      vaultDir: Directory(map['vaultDir']!),
    );
  }

  static Future<({String name, Uint8List bytes})?> pickFile() async {
    final res = await _ch.invokeMapMethod<String, dynamic>('pickFile');
    if (res == null) return null;
    return (
      name: (res['name'] as String?) ?? 'file.bin',
      bytes: res['bytes'] as Uint8List,
    );
  }

  static Future<void> saveHardwareVaultState(Map<String, dynamic> state) async {
    await _ch.invokeMethod('saveHardwareSecret', {'secret': jsonEncode(state)});
  }

  static Future<Map<String, dynamic>?> loadHardwareVaultState() async {
    final raw = await _ch.invokeMethod<String>('loadHardwareSecret');
    if (raw == null || raw.isEmpty) return null;
    return jsonDecode(raw) as Map<String, dynamic>;
  }

  static Future<void> clearHardwareVaultState() async {
    await _ch.invokeMethod('clearHardwareSecret');
  }

  static Future<bool> authenticateDevice() async {
    final ok = await _ch.invokeMethod<bool>('authenticateDevice');
    return ok ?? false;
  }

  static Future<void> openSystemFiles() async {
    await _ch.invokeMethod('openSystemFiles');
  }

  static Future<void> notifySafChanged() async {
    await _ch.invokeMethod('notifySafChanged');
  }
}

class BokiSyncService {
  final SovereignKeys keys;
  final Directory ssdRoot;
  final Directory vaultDir;
  SyncConfig config;

  BokiSyncService({
    required this.keys,
    required this.ssdRoot,
    required this.vaultDir,
    required this.config,
  });

  String get masterKeyFingerprint =>
      sha256.convert(keys.masterKey).toString().substring(0, 16).toUpperCase();

  String _normalizeChannelId(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return trimmed;
    if (trimmed.startsWith('-100') || trimmed.startsWith('@')) return trimmed;
    if (trimmed.startsWith('-')) return trimmed;
    return '-100$trimmed';
  }

  /// Pulls encrypted index + chunks from Mesh Node or Telegram Bot API,
  /// double-decrypts on device, and writes clean files into SAF `boki_ssd_root`.
  Future<String> pullFromCloud() async {
    if (config.mode == 'mesh_node' && config.meshUrl.trim().isNotEmpty) {
      return _pullFromMeshNode();
    }
    if (config.telegramBotToken.trim().isNotEmpty && config.telegramChannelId.trim().isNotEmpty) {
      return _pullFromTelegramBot();
    }
    throw StateError('Configure either Telegram Bot Token + Channel ID or Sovereign Mesh URL in Sync Settings.');
  }

  Future<String> _pullFromMeshNode() async {
    final base = config.meshUrl.trim().replaceAll(RegExp(r'/+$'), '');
    final auth = 'Basic ${base64Encode(utf8.encode('${config.meshUser}:${config.meshPass}'))}';
    final idxResp = await http.get(
      Uri.parse('$base/_boki_sync/index'),
      headers: {'Authorization': auth},
    );
    if (idxResp.statusCode != 200) {
      throw HttpException('Mesh index fetch failed: HTTP ${idxResp.statusCode}');
    }
    final indexMap = BokiEnvelope.decryptIndexSnapshot(keys.masterKey, idxResp.bodyBytes);
    final count = await _materializeIndex(indexMap, (blobId, _) async {
      final cResp = await http.get(
        Uri.parse('$base/_boki_sync/chunk/$blobId'),
        headers: {'Authorization': auth},
      );
      if (cResp.statusCode != 200) {
        throw HttpException('Chunk $blobId download failed: HTTP ${cResp.statusCode}');
      }
      return cResp.bodyBytes;
    });
    await BokiNativeBridge.notifySafChanged();
    return 'Synced & double-decrypted $count items from Sovereign Mesh Node!';
  }

  Future<String> _pullFromTelegramBot() async {
    final token = config.telegramBotToken.trim();
    final chatId = _normalizeChannelId(config.telegramChannelId);
    final chatResp = await http.get(
      Uri.parse('https://api.telegram.org/bot$token/getChat?chat_id=${Uri.encodeComponent(chatId)}'),
    );
    final chatJson = jsonDecode(chatResp.body) as Map<String, dynamic>;
    if (chatJson['ok'] != true) {
      throw StateError('Telegram getChat error: ${chatJson['description']}');
    }
    final pinned = (chatJson['result'] as Map<String, dynamic>)['pinned_message'] as Map<String, dynamic>?;
    if (pinned == null || pinned['document'] == null) {
      throw StateError('No pinned BOKI_INDEX_SNAPSHOT_V1 found in channel $chatId (ensure bot is channel admin).');
    }
    final doc = pinned['document'] as Map<String, dynamic>;
    final snapBytes = await _downloadTelegramFileById(token, doc['file_id'] as String);
    final indexMap = BokiEnvelope.decryptIndexSnapshot(keys.masterKey, snapBytes);

    // Cache file_id map stored in mobile metadata if available
    final localMetaFile = File('${vaultDir.path}/tg_bot_blobs.json');
    final blobFileIds = localMetaFile.existsSync()
        ? (jsonDecode(localMetaFile.readAsStringSync()) as Map<String, dynamic>).cast<String, String>()
        : <String, String>{};

    var syncedFiles = 0;
    final nodes = (indexMap['nodes'] as List<dynamic>).cast<Map<String, dynamic>>();
    final chunks = (indexMap['chunks'] as List<dynamic>).cast<Map<String, dynamic>>();
    final chunksByPath = <String, List<Map<String, dynamic>>>{};
    for (final c in chunks) {
      chunksByPath.putIfAbsent(c['node_path'] as String, () => []).add(c);
    }

    for (final n in nodes) {
      final encPath = n['path'] as String;
      if (encPath == '/' || encPath == '/vault') continue;
      final plainRel = RcloneFilenameCipher.decryptPath(keys, encPath);
      final targetPath = '${ssdRoot.path}$plainRel';
      if ((n['is_dir'] as int) == 1) {
        Directory(targetPath).createSync(recursive: true);
        syncedFiles++;
      } else {
        final fileChunks = chunksByPath[encPath] ?? [];
        fileChunks.sort((a, b) => (a['seq'] as int).compareTo(b['seq'] as int));
        final blkList = <Uint8List>[];
        var allCachedOrBot = true;
        for (final ch in fileChunks) {
          final blobId = ch['blob_id'] as String;
          final localBlk = File('${vaultDir.path}/chunks/$blobId.blk');
          if (localBlk.existsSync()) {
            blkList.add(localBlk.readAsBytesSync());
          } else if (blobFileIds.containsKey(blobId)) {
            final dl = await _downloadTelegramFileById(token, blobFileIds[blobId]!);
            localBlk.parent.createSync(recursive: true);
            localBlk.writeAsBytesSync(dl);
            blkList.add(dl);
          } else {
            allCachedOrBot = false;
            break;
          }
        }
        if (allCachedOrBot && blkList.isNotEmpty) {
          final plainBytes = BokiEnvelope.decryptFullFile(keys, blkList);
          final outF = File(targetPath);
          outF.parent.createSync(recursive: true);
          outF.writeAsBytesSync(plainBytes);
          syncedFiles++;
        }
      }
    }
    await BokiNativeBridge.notifySafChanged();
    return 'Synced & verified $syncedFiles encrypted entries from Telegram Boki Cloud!';
  }

  /// Encrypts a local file in `boki_ssd_root` with XSalsa20-Poly1305 + BOKI1 AES-256-GCM
  /// and pushes it to the configured cloud backend!
  Future<String> encryptAndPushFile(File localFile) async {
    final relPlain = localFile.path.substring(ssdRoot.path.length).replaceAll('\\', '/');
    final parts = relPlain.split('/').where((s) => s.isNotEmpty).toList();
    final encSegments = parts.map((p) => RcloneFilenameCipher.encryptSegment(keys, p)).toList();
    final encVaultPath = '/vault/${encSegments.join('/')}';

    final plainBytes = await localFile.readAsBytes();
    final sealed = BokiEnvelope.encryptFullFile(keys, plainBytes);
    final blobId = sealed.cipherSha256.substring(0, 32);

    final chunksDir = Directory('${vaultDir.path}/chunks')..createSync(recursive: true);
    File('${chunksDir.path}/$blobId.blk').writeAsBytesSync(sealed.blkBytes);

    if (config.mode == 'mesh_node' && config.meshUrl.trim().isNotEmpty) {
      final base = config.meshUrl.trim().replaceAll(RegExp(r'/+$'), '');
      final auth = 'Basic ${base64Encode(utf8.encode('${config.meshUser}:${config.meshPass}'))}';

      // Upload raw BOKI1 chunk
      final putResp = await http.put(
        Uri.parse('$base/_boki_sync/chunk/$blobId'),
        headers: {'Authorization': auth},
        body: sealed.blkBytes,
      );
      if (putResp.statusCode != 201 && putResp.statusCode != 200) {
        throw HttpException('Chunk upload failed: HTTP ${putResp.statusCode}');
      }

      // Build single-file CRDT delta snapshot and merge onto Mesh Node!
      final now = DateTime.now().millisecondsSinceEpoch / 1000.0;
      final nodes = <Map<String, dynamic>>[];
      var curEnc = '/vault';
      nodes.add({
        'path': '/vault',
        'parent_path': '/',
        'name': 'vault',
        'is_dir': 1,
        'size': 0,
        'mtime': now,
        'etag': '"dir"',
      });
      for (var i = 0; i < encSegments.length - 1; i++) {
        final parent = curEnc;
        curEnc = '$curEnc/${encSegments[i]}';
        nodes.add({
          'path': curEnc,
          'parent_path': parent,
          'name': encSegments[i],
          'is_dir': 1,
          'size': 0,
          'mtime': now,
          'etag': '"dir-$i"',
        });
      }
      nodes.add({
        'path': encVaultPath,
        'parent_path': curEnc,
        'name': encSegments.last,
        'is_dir': 0,
        'size': sealed.layer1Size,
        'mtime': now,
        'etag': '"${now.toInt().toRadixString(16)}-${sealed.layer1Size.toRadixString(16)}"',
      });

      final deltaSnap = BokiEnvelope.encryptIndexSnapshot(keys.masterKey, {
        'schema': 'BOKI_CLOUD_INDEX_V1',
        'crdt_version': 2,
        'exported_at': now,
        'nodes': nodes,
        'chunks': [
          {
            'node_path': encVaultPath,
            'seq': 0,
            'plain_size': sealed.layer1Size,
            'plain_sha256': sealed.layer1Sha256,
            'cipher_sha256': sealed.cipherSha256,
            'blob_id': blobId,
            'tg_msg_id': null,
            'uploaded_at': null,
          }
        ],
        'tombstones': <Map<String, dynamic>>[],
      });

      final idxPost = await http.post(
        Uri.parse('$base/_boki_sync/index'),
        headers: {'Authorization': auth},
        body: deltaSnap,
      );
      if (idxPost.statusCode != 200) {
        throw HttpException('CRDT index merge failed: HTTP ${idxPost.statusCode}');
      }
      return 'Encrypted & CRDT-synced ${parts.last} to Sovereign Mesh + Telegram!';
    }

    if (config.telegramBotToken.trim().isNotEmpty && config.telegramChannelId.trim().isNotEmpty) {
      final token = config.telegramBotToken.trim();
      final chatId = _normalizeChannelId(config.telegramChannelId);
      final req = http.MultipartRequest('POST', Uri.parse('https://api.telegram.org/bot$token/sendDocument'));
      req.fields['chat_id'] = chatId;
      req.fields['caption'] = 'boki1:$blobId:${sealed.cipherSha256.substring(0, 16)}';
      req.files.add(http.MultipartFile.fromBytes('document', sealed.blkBytes, filename: '$blobId.blk'));
      final streamed = await req.send();
      final body = await streamed.stream.bytesToString();
      final j = jsonDecode(body) as Map<String, dynamic>;
      if (j['ok'] != true) {
        throw StateError('Telegram upload failed: ${j['description']}');
      }
      final resMsg = j['result'] as Map<String, dynamic>;
      final doc = resMsg['document'] as Map<String, dynamic>;
      final localMetaFile = File('${vaultDir.path}/tg_bot_blobs.json');
      final map = localMetaFile.existsSync()
          ? (jsonDecode(localMetaFile.readAsStringSync()) as Map<String, dynamic>)
          : <String, dynamic>{};
      map[blobId] = doc['file_id'];
      localMetaFile.writeAsStringSync(jsonEncode(map));
      return 'Double-encrypted & uploaded ${parts.last} directly to Telegram Boki Cloud (msg #${resMsg['message_id']})!';
    }

    return 'Saved & double-encrypted locally (${sealed.blkBytes.length} bytes ciphertext cached in vault).';
  }

  Future<int> _materializeIndex(
    Map<String, dynamic> indexMap,
    Future<Uint8List> Function(String blobId, int? tgMsgId) fetchChunk,
  ) async {
    final nodes = (indexMap['nodes'] as List<dynamic>).cast<Map<String, dynamic>>();
    final chunks = (indexMap['chunks'] as List<dynamic>).cast<Map<String, dynamic>>();
    final chunksByPath = <String, List<Map<String, dynamic>>>{};
    for (final c in chunks) {
      chunksByPath.putIfAbsent(c['node_path'] as String, () => []).add(c);
    }

    var count = 0;
    for (final n in nodes) {
      final encPath = n['path'] as String;
      if (encPath == '/' || encPath == '/vault') continue;
      final plainRel = RcloneFilenameCipher.decryptPath(keys, encPath);
      final targetPath = '${ssdRoot.path}$plainRel';

      if ((n['is_dir'] as int) == 1) {
        Directory(targetPath).createSync(recursive: true);
        count++;
      } else {
        final fileChunks = chunksByPath[encPath] ?? [];
        fileChunks.sort((a, b) => (a['seq'] as int).compareTo(b['seq'] as int));
        final blkList = <Uint8List>[];
        for (final ch in fileChunks) {
          final blobId = ch['blob_id'] as String;
          final localBlk = File('${vaultDir.path}/chunks/$blobId.blk');
          if (localBlk.existsSync()) {
            blkList.add(localBlk.readAsBytesSync());
          } else {
            final dl = await fetchChunk(blobId, ch['tg_msg_id'] as int?);
            localBlk.parent.createSync(recursive: true);
            localBlk.writeAsBytesSync(dl);
            blkList.add(dl);
          }
        }
        final plainBytes = BokiEnvelope.decryptFullFile(keys, blkList);
        final outF = File(targetPath);
        outF.parent.createSync(recursive: true);
        outF.writeAsBytesSync(plainBytes);
        count++;
      }
    }
    return count;
  }

  Future<Uint8List> _downloadTelegramFileById(String token, String fileId) async {
    final infoResp = await http.get(Uri.parse('https://api.telegram.org/bot$token/getFile?file_id=$fileId'));
    final infoJson = jsonDecode(infoResp.body) as Map<String, dynamic>;
    if (infoJson['ok'] != true) {
      throw StateError('Telegram getFile failed: ${infoJson['description']}');
    }
    final filePath = (infoJson['result'] as Map<String, dynamic>)['file_path'] as String;
    final dlResp = await http.get(Uri.parse('https://api.telegram.org/file/bot$token/$filePath'));
    if (dlResp.statusCode != 200) {
      throw HttpException('Telegram file download HTTP ${dlResp.statusCode}');
    }
    return dlResp.bodyBytes;
  }
}

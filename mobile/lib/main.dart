import 'dart:io';
import 'dart:math';
import 'dart:typed_data';
import 'package:flutter/material.dart';
import 'crypto/boki_crypto.dart';
import 'services/boki_sync_service.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const BokiCloudApp());
}

class BokiCloudApp extends StatelessWidget {
  const BokiCloudApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Boki Cloud SSD',
      debugShowCheckedModeBanner: false,
      themeMode: ThemeMode.dark,
      darkTheme: ThemeData(
        useMaterial3: true,
        brightness: Brightness.dark,
        colorSchemeSeed: const Color(0xFF00E5FF),
        scaffoldBackgroundColor: const Color(0xFF0A0E17),
        cardTheme: CardThemeData(
          color: const Color(0xFF131A2A),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
        ),
      ),
      home: const BokiHomeShell(),
    );
  }
}

class BokiHomeShell extends StatefulWidget {
  const BokiHomeShell({super.key});

  @override
  State<BokiHomeShell> createState() => _BokiHomeShellState();
}

class _BokiHomeShellState extends State<BokiHomeShell> {
  int _tabIndex = 0;
  bool _loading = true;
  bool _locked = false;
  Directory? _ssdRoot;
  Directory? _vaultDir;
  SovereignKeys? _keys;
  SyncConfig _syncConfig = const SyncConfig();
  String _statusBanner = 'Initializing Sovereign 1.0 PB Virtual SSD...';
  Directory? _currentBrowseDir;

  @override
  void initState() {
    super.initState();
    _boot();
  }

  Future<void> _boot() async {
    try {
      final dirs = await BokiNativeBridge.getDirectories();
      _ssdRoot = dirs.ssdRoot;
      _vaultDir = dirs.vaultDir;
      _ensureKnowledgeBaseDirs(dirs.ssdRoot);
      _currentBrowseDir = Directory('${dirs.ssdRoot.path}/Boki-Cloud-Knowledge-Base');

      final saved = await BokiNativeBridge.loadHardwareVaultState();
      if (saved != null && saved['keys'] != null) {
        final authed = await BokiNativeBridge.authenticateDevice();
        if (!authed) {
          setState(() {
            _locked = true;
            _loading = false;
            _statusBanner = 'Vault locked by Android Biometric / Keystore.';
          });
          return;
        }
        _keys = SovereignKeys.fromJson(saved['keys'] as Map<String, dynamic>);
        if (saved['sync'] != null) {
          _syncConfig = SyncConfig.fromJson(saved['sync'] as Map<String, dynamic>);
        }
        _statusBanner = 'Zero-Knowledge Keys active (Android Keystore Hardware-Backed).';
      } else {
        _statusBanner = 'SAF 1.0 PB Drive mounted! Import your boki-cloud-recovery-kit.enc to link cloud keys.';
      }
    } catch (e) {
      _statusBanner = 'Init warning: $e';
    }
    if (mounted) {
      setState(() => _loading = false);
    }
  }

  void _ensureKnowledgeBaseDirs(Directory root) {
    final kb = Directory('${root.path}/Boki-Cloud-Knowledge-Base');
    for (final sub in const [
      '.obsidian',
      '00-Inbox',
      '10-Knowledge-Core',
      '20-Research',
      '30-Projects',
      '40-Encrypted-Media',
      '90-Architecture',
    ]) {
      Directory('${kb.path}/$sub').createSync(recursive: true);
    }
    final welcome = File('${kb.path}/00-Inbox/WELCOME-BOKI-CLOUD.md');
    if (!welcome.existsSync()) {
      welcome.writeAsStringSync(
        '# Boki Cloud — Sovereign 1.0 PB Virtual SSD\n\n'
        'Your isolated Knowledge Base is live on Android via native `DocumentsProvider` (SAF).\n\n'
        '- Open **Obsidian Android** -> *Open folder as vault* -> select **Boki Cloud (1.0 PB SSD)**!\n'
        '- Import `boki-cloud-recovery-kit.enc` on the SSD Dashboard tab to sync encrypted chunks with Desktop Linux & Windows.\n',
      );
    }
  }

  Future<void> _persistState() async {
    if (_keys == null) return;
    await BokiNativeBridge.saveHardwareVaultState({
      'keys': _keys!.toJson(),
      'sync': _syncConfig.toJson(),
    });
  }

  Future<void> _importRecoveryKit() async {
    final picked = await BokiNativeBridge.pickFile();
    if (picked == null || !mounted) return;

    final passCtrl = TextEditingController();
    final pass = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Unlock Recovery Kit'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Selected: ${picked.name}', style: const TextStyle(fontSize: 13, color: Colors.white70)),
            const SizedBox(height: 12),
            TextField(
              controller: passCtrl,
              obscureText: true,
              decoration: const InputDecoration(
                labelText: 'Recovery Passphrase',
                border: OutlineInputBorder(),
              ),
            ),
          ],
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(ctx, passCtrl.text), child: const Text('Unlock')),
        ],
      ),
    );
    if (pass == null || pass.isEmpty) return;

    setState(() {
      _loading = true;
      _statusBanner = 'Deriving Scrypt (N=32768) & verifying AES-256-GCM tag...';
    });

    try {
      final unlocked = SovereignKeys.unlockRecoveryKit(picked.bytes, pass);
      _keys = unlocked;
      await _persistState();
      setState(() {
        _statusBanner = 'Sovereign keys unlocked & sealed in Android Hardware Keystore!';
      });
    } catch (e) {
      setState(() {
        _statusBanner = 'Failed to unlock kit: $e';
      });
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  Future<void> _generateFreshMobileVault() async {
    final rng = Random.secure();
    final mKey = Uint8List.fromList(List<int>.generate(32, (_) => rng.nextInt(256)));
    String randToken() => List<int>.generate(32, (_) => rng.nextInt(256))
        .map((b) => b.toRadixString(16).padLeft(2, '0'))
        .join();
    setState(() => _loading = true);
    try {
      _keys = SovereignKeys.fromRaw(
        masterKey: mKey,
        cryptPassword: randToken(),
        cryptSalt: randToken(),
      );
      await _persistState();
      setState(() {
        _statusBanner = 'Generated fresh 256-bit Sovereign Vault in Android Hardware Keystore!';
      });
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  Future<void> _runCloudPull() async {
    if (_keys == null || _ssdRoot == null || _vaultDir == null) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Import your recovery kit or generate keys first.')),
      );
      return;
    }
    setState(() {
      _loading = true;
      _statusBanner = 'Pulling & double-decrypting Boki Cloud chunks...';
    });
    try {
      final svc = BokiSyncService(
        keys: _keys!,
        ssdRoot: _ssdRoot!,
        vaultDir: _vaultDir!,
        config: _syncConfig,
      );
      final msg = await svc.pullFromCloud();
      setState(() => _statusBanner = msg);
    } catch (e) {
      setState(() => _statusBanner = 'Sync error: $e');
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  int _calculateLocalBytes() {
    if (_ssdRoot == null || !_ssdRoot!.existsSync()) return 0;
    var sum = 0;
    for (final e in _ssdRoot!.listSync(recursive: true)) {
      if (e is File) sum += e.lengthSync();
    }
    return sum;
  }

  String _fmtBytes(int b) {
    if (b < 1024) return '$b B';
    if (b < 1024 * 1024) return '${(b / 1024).toStringAsFixed(1)} KB';
    if (b < 1024 * 1024 * 1024) return '${(b / (1024 * 1024)).toStringAsFixed(2)} MB';
    return '${(b / (1024 * 1024 * 1024)).toStringAsFixed(2)} GB';
  }

  @override
  Widget build(BuildContext context) {
    if (_locked) {
      return Scaffold(
        body: Center(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                const Icon(Icons.lock_outline, size: 72, color: Color(0xFF00E5FF)),
                const SizedBox(height: 16),
                const Text('Boki Cloud SSD Locked', style: TextStyle(fontSize: 22, fontWeight: FontWeight.bold)),
                const SizedBox(height: 8),
                Text(_statusBanner, textAlign: TextAlign.center, style: const TextStyle(color: Colors.white70)),
                const SizedBox(height: 24),
                FilledButton.icon(
                  onPressed: () {
                    setState(() {
                      _locked = false;
                      _loading = true;
                    });
                    _boot();
                  },
                  icon: const Icon(Icons.fingerprint),
                  label: const Text('Unlock with Biometrics / PIN'),
                ),
              ],
            ),
          ),
        ),
      );
    }

    return Scaffold(
      appBar: AppBar(
        backgroundColor: const Color(0xFF0A0E17),
        title: const Row(
          children: [
            Icon(Icons.storage_rounded, color: Color(0xFF00E5FF)),
            SizedBox(width: 10),
            Text('Boki Cloud SSD', style: TextStyle(fontWeight: FontWeight.w700)),
          ],
        ),
        actions: [
          if (_keys != null)
            const Padding(
              padding: EdgeInsets.only(right: 12),
              child: Chip(
                avatar: Icon(Icons.verified_user, size: 16, color: Colors.greenAccent),
                label: Text('AEAD x2', style: TextStyle(fontSize: 12)),
              ),
            ),
        ],
      ),
      body: _loading
          ? Center(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  const CircularProgressIndicator(),
                  const SizedBox(height: 16),
                  Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 24),
                    child: Text(_statusBanner, textAlign: TextAlign.center),
                  ),
                ],
              ),
            )
          : IndexedStack(
              index: _tabIndex,
              children: [
                _buildDashboardTab(),
                _buildExplorerTab(),
                _buildSyncSettingsTab(),
              ],
            ),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _tabIndex,
        onDestinationSelected: (idx) => setState(() => _tabIndex = idx),
        destinations: const [
          NavigationDestination(icon: Icon(Icons.memory), label: '1.0 PB SSD'),
          NavigationDestination(icon: Icon(Icons.folder_special_outlined), label: 'Knowledge Base'),
          NavigationDestination(icon: Icon(Icons.sync_lock), label: 'Sync & Crypto'),
        ],
      ),
    );
  }

  Widget _buildDashboardTab() {
    final used = _calculateLocalBytes();
    final svc = (_keys != null && _ssdRoot != null && _vaultDir != null)
        ? BokiSyncService(keys: _keys!, ssdRoot: _ssdRoot!, vaultDir: _vaultDir!, config: _syncConfig)
        : null;

    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(20),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Container(
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: const Color(0xFF00E5FF).withValues(alpha: 0.14),
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: const Icon(Icons.sd_storage_rounded, size: 32, color: Color(0xFF00E5FF)),
                    ),
                    const SizedBox(width: 16),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          const Text(
                            'Boki Cloud Virtual SSD',
                            style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold),
                          ),
                          Text(
                            '1.0 PiB (1.1 PB) Available • ${_fmtBytes(used)} Cached Locally',
                            style: const TextStyle(color: Colors.white70, fontSize: 13),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 16),
                ClipRRect(
                  borderRadius: BorderRadius.circular(8),
                  child: const LinearProgressIndicator(value: 0.015, minHeight: 8),
                ),
                const SizedBox(height: 14),
                Text(_statusBanner, style: const TextStyle(fontSize: 13, color: Color(0xFF80DEEA))),
                if (svc != null) ...[
                  const SizedBox(height: 8),
                  Text(
                    'Master Key SHA-256: ${svc.masterKeyFingerprint}',
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 12, color: Colors.white54),
                  ),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                const Text('Native Android SAF Integration', style: TextStyle(fontWeight: FontWeight.bold, fontSize: 16)),
                const SizedBox(height: 6),
                const Text(
                  'Boki Cloud is mounted directly inside Android System Files & Obsidian via DocumentsProvider (zero root, zero Termux).',
                  style: TextStyle(fontSize: 13, color: Colors.white70),
                ),
                const SizedBox(height: 14),
                FilledButton.icon(
                  onPressed: BokiNativeBridge.openSystemFiles,
                  icon: const Icon(Icons.open_in_new),
                  label: const Text('Open Boki Cloud SSD in Android Files'),
                ),
                const SizedBox(height: 10),
                OutlinedButton.icon(
                  onPressed: _runCloudPull,
                  icon: const Icon(Icons.cloud_sync),
                  label: const Text('Sync & Decrypt Latest Cloud Snapshot'),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                const Text('Zero-Knowledge Key Management', style: TextStyle(fontWeight: FontWeight.bold, fontSize: 16)),
                const SizedBox(height: 6),
                const Text(
                  'Join your Desktop Linux / Windows Boki Cloud by importing your boki-cloud-recovery-kit.enc file.',
                  style: TextStyle(fontSize: 13, color: Colors.white70),
                ),
                const SizedBox(height: 14),
                FilledButton.tonalIcon(
                  onPressed: _importRecoveryKit,
                  icon: const Icon(Icons.vpn_key_rounded),
                  label: Text(_keys == null ? 'Import boki-cloud-recovery-kit.enc' : 'Replace Recovery Kit (.enc)'),
                ),
                if (_keys == null) ...[
                  const SizedBox(height: 8),
                  TextButton.icon(
                    onPressed: _generateFreshMobileVault,
                    icon: const Icon(Icons.add_moderator),
                    label: const Text('Or Generate Standalone Mobile Vault'),
                  ),
                ],
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildExplorerTab() {
    final dir = _currentBrowseDir ?? _ssdRoot;
    if (dir == null) return const Center(child: Text('SSD root unavailable'));
    if (!dir.existsSync()) dir.createSync(recursive: true);

    final items = dir.listSync()
      ..sort((a, b) {
        final aDir = a is Directory ? 0 : 1;
        final bDir = b is Directory ? 0 : 1;
        if (aDir != bDir) return aDir.compareTo(bDir);
        return a.path.toLowerCase().compareTo(b.path.toLowerCase());
      });

    final canGoUp = _ssdRoot != null && dir.path != _ssdRoot!.path;

    return Column(
      children: [
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
          color: const Color(0xFF131A2A),
          child: Row(
            children: [
              if (canGoUp)
                IconButton(
                  icon: const Icon(Icons.arrow_upward),
                  onPressed: () => setState(() => _currentBrowseDir = dir.parent),
                ),
              Expanded(
                child: Text(
                  dir.path.replaceFirst(_ssdRoot!.path, 'Boki-SSD:'),
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 13),
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              IconButton(
                tooltip: 'New Markdown Note',
                icon: const Icon(Icons.note_add_outlined, color: Color(0xFF00E5FF)),
                onPressed: () => _createOrEditNote(dir, null),
              ),
              IconButton(
                tooltip: 'Import & Encrypt File',
                icon: const Icon(Icons.upload_file_outlined),
                onPressed: () => _importExternalFileIntoDir(dir),
              ),
            ],
          ),
        ),
        Expanded(
          child: items.isEmpty
              ? const Center(child: Text('Empty folder', style: TextStyle(color: Colors.white54)))
              : ListView.separated(
                  itemCount: items.length,
                  separatorBuilder: (_, __) => const Divider(height: 1, color: Colors.white10),
                  itemBuilder: (ctx, idx) {
                    final entity = items[idx];
                    final name = entity.path.split(Platform.pathSeparator).last;
                    final isDir = entity is Directory;
                    return ListTile(
                      leading: Icon(
                        isDir ? Icons.folder_rounded : Icons.description_outlined,
                        color: isDir ? Colors.amberAccent : const Color(0xFF00E5FF),
                      ),
                      title: Text(name),
                      subtitle: isDir ? null : Text(_fmtBytes((entity as File).lengthSync())),
                      onTap: () {
                        if (isDir) {
                          setState(() => _currentBrowseDir = entity);
                        } else if (name.endsWith('.md') || name.endsWith('.txt') || name.endsWith('.json')) {
                          _createOrEditNote(dir, entity as File);
                        }
                      },
                    );
                  },
                ),
        ),
      ],
    );
  }

  Future<void> _createOrEditNote(Directory parentDir, File? existing) async {
    final nameCtrl = TextEditingController(
      text: existing != null ? existing.path.split(Platform.pathSeparator).last : 'Note-${DateTime.now().millisecondsSinceEpoch ~/ 1000}.md',
    );
    final bodyCtrl = TextEditingController(
      text: existing != null ? existing.readAsStringSync() : '# New Sovereign Note\n\n',
    );

    final saved = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(existing == null ? 'New Knowledge Base Note' : 'Edit Note'),
        content: SizedBox(
          width: double.maxFinite,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              TextField(
                controller: nameCtrl,
                enabled: existing == null,
                decoration: const InputDecoration(labelText: 'Filename (.md)'),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: bodyCtrl,
                maxLines: 10,
                decoration: const InputDecoration(
                  labelText: 'Markdown Content',
                  border: OutlineInputBorder(),
                ),
              ),
            ],
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
          FilledButton.icon(
            onPressed: () => Navigator.pop(ctx, true),
            icon: const Icon(Icons.enhanced_encryption),
            label: const Text('Save & Encrypt'),
          ),
        ],
      ),
    );

    if (saved != true) return;
    final target = existing ?? File('${parentDir.path}/${nameCtrl.text.trim()}');
    target.writeAsStringSync(bodyCtrl.text);
    await BokiNativeBridge.notifySafChanged();
    setState(() {});

    if (_keys != null && _ssdRoot != null && _vaultDir != null) {
      try {
        final svc = BokiSyncService(keys: _keys!, ssdRoot: _ssdRoot!, vaultDir: _vaultDir!, config: _syncConfig);
        final msg = await svc.encryptAndPushFile(target);
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
          setState(() => _statusBanner = msg);
        }
      } catch (e) {
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Saved locally (cloud sync warning: $e)')));
        }
      }
    }
  }

  Future<void> _importExternalFileIntoDir(Directory parentDir) async {
    final picked = await BokiNativeBridge.pickFile();
    if (picked == null) return;
    final out = File('${parentDir.path}/${picked.name}');
    out.writeAsBytesSync(picked.bytes);
    await BokiNativeBridge.notifySafChanged();
    setState(() {});

    if (_keys != null && _ssdRoot != null && _vaultDir != null) {
      try {
        final svc = BokiSyncService(keys: _keys!, ssdRoot: _ssdRoot!, vaultDir: _vaultDir!, config: _syncConfig);
        final msg = await svc.encryptAndPushFile(out);
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
        }
      } catch (e) {
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Imported locally ($e)')));
        }
      }
    }
  }

  Widget _buildSyncSettingsTab() {
    final botCtrl = TextEditingController(text: _syncConfig.telegramBotToken);
    final chanCtrl = TextEditingController(text: _syncConfig.telegramChannelId);
    final meshUrlCtrl = TextEditingController(text: _syncConfig.meshUrl);
    final meshUserCtrl = TextEditingController(text: _syncConfig.meshUser);
    final meshPassCtrl = TextEditingController(text: _syncConfig.meshPass);

    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Cloud Transport Mode', style: TextStyle(fontWeight: FontWeight.bold, fontSize: 16)),
                const SizedBox(height: 8),
                SegmentedButton<String>(
                  segments: const [
                    ButtonSegment(value: 'telegram_bot', label: Text('Direct Telegram'), icon: Icon(Icons.send)),
                    ButtonSegment(value: 'mesh_node', label: Text('Mesh / PC Node'), icon: Icon(Icons.hub)),
                  ],
                  selected: {_syncConfig.mode},
                  onSelectionChanged: (sel) {
                    setState(() {
                      _syncConfig = SyncConfig(
                        mode: sel.first,
                        telegramBotToken: _syncConfig.telegramBotToken,
                        telegramChannelId: _syncConfig.telegramChannelId,
                        meshUrl: _syncConfig.meshUrl,
                        meshUser: _syncConfig.meshUser,
                        meshPass: _syncConfig.meshPass,
                      );
                    });
                    _persistState();
                  },
                ),
                const SizedBox(height: 16),
                if (_syncConfig.mode == 'telegram_bot') ...[
                  const Text(
                    'Direct Telegram Cloud Mode (works even when your PC is powered OFF! Add your private bot as Admin in your "Boki Cloud" channel):',
                    style: TextStyle(fontSize: 12, color: Colors.white70),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    controller: botCtrl,
                    obscureText: true,
                    decoration: const InputDecoration(
                      labelText: 'Telegram Bot Token',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    controller: chanCtrl,
                    decoration: const InputDecoration(
                      labelText: 'Boki Cloud Channel ID (e.g. -1001234567890)',
                      border: OutlineInputBorder(),
                    ),
                  ),
                ] else ...[
                  const Text(
                    'Sovereign Mesh Mode (LAN / WireGuard / ZeroTier / Tailscale -> http://<pc-ip>:18946):',
                    style: TextStyle(fontSize: 12, color: Colors.white70),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    controller: meshUrlCtrl,
                    decoration: const InputDecoration(
                      labelText: 'Node URL (e.g. http://192.168.1.10:18946)',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    controller: meshUserCtrl,
                    decoration: const InputDecoration(labelText: 'WebDAV User', border: OutlineInputBorder()),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    controller: meshPassCtrl,
                    obscureText: true,
                    decoration: const InputDecoration(labelText: 'WebDAV Secret', border: OutlineInputBorder()),
                  ),
                ],
                const SizedBox(height: 16),
                FilledButton.icon(
                  onPressed: () async {
                    _syncConfig = SyncConfig(
                      mode: _syncConfig.mode,
                      telegramBotToken: botCtrl.text.trim(),
                      telegramChannelId: chanCtrl.text.trim(),
                      meshUrl: meshUrlCtrl.text.trim(),
                      meshUser: meshUserCtrl.text.trim(),
                      meshPass: meshPassCtrl.text.trim(),
                    );
                    await _persistState();
                    if (mounted) {
                      ScaffoldMessenger.of(context).showSnackBar(
                        const SnackBar(content: Text('Sync configuration saved to Android Hardware Keystore!')),
                      );
                    }
                  },
                  icon: const Icon(Icons.save),
                  label: const Text('Save Sync Settings'),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

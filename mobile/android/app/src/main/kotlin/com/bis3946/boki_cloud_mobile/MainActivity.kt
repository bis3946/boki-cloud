package com.bis3946.boki_cloud_mobile

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.provider.DocumentsContract
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class MainActivity : FlutterActivity() {
    companion object {
        private const val CHANNEL = "com.bis3946.bokicloud/native"
        private const val KEYSTORE_ALIAS = "boki_cloud_master_wrap_v1"
        private const val PREFS_NAME = "boki_cloud_keystore_prefs"
        private const val REQ_PICK_FILE = 9901
        private const val REQ_AUTH_DEVICE = 9902
    }

    private var pendingPickResult: MethodChannel.Result? = null
    private var pendingAuthResult: MethodChannel.Result? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL).setMethodCallHandler { call, result ->
            when (call.method) {
                "getPaths" -> {
                    val ssdRoot = File(filesDir, "boki_ssd_root").apply { mkdirs() }
                    val vaultDir = File(filesDir, "boki_vault").apply { mkdirs() }
                    result.success(
                        mapOf(
                            "ssdRoot" to ssdRoot.absolutePath,
                            "vaultDir" to vaultDir.absolutePath
                        )
                    )
                }
                "pickFile" -> {
                    if (pendingPickResult != null) {
                        result.error("BUSY", "File picker already active", null)
                        return@setMethodCallHandler
                    }
                    pendingPickResult = result
                    val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                        addCategory(Intent.CATEGORY_OPENABLE)
                        type = "*/*"
                    }
                    @Suppress("DEPRECATION")
                    startActivityForResult(intent, REQ_PICK_FILE)
                }
                "saveHardwareSecret" -> {
                    try {
                        val plain = call.argument<String>("secret") ?: ""
                        saveEncryptedSecret(plain)
                        result.success(true)
                    } catch (e: Exception) {
                        result.error("KEYSTORE_ERR", e.message, null)
                    }
                }
                "loadHardwareSecret" -> {
                    try {
                        result.success(loadEncryptedSecret())
                    } catch (e: Exception) {
                        result.error("KEYSTORE_ERR", e.message, null)
                    }
                }
                "clearHardwareSecret" -> {
                    getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit().clear().apply()
                    result.success(true)
                }
                "authenticateDevice" -> {
                    val km = getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
                    if (!km.isKeyguardSecure) {
                        result.success(true)
                        return@setMethodCallHandler
                    }
                    @Suppress("DEPRECATION")
                    val intent = km.createConfirmDeviceCredentialIntent(
                        "Unlock Boki Cloud SSD",
                        "Verify biometric / device lock to access zero-knowledge keys"
                    )
                    if (intent == null) {
                        result.success(true)
                    } else {
                        pendingAuthResult = result
                        @Suppress("DEPRECATION")
                        startActivityForResult(intent, REQ_AUTH_DEVICE)
                    }
                }
                "openSystemFiles" -> {
                    try {
                        val rootUri = DocumentsContract.buildRootUri(
                            BokiDocumentsProvider.AUTHORITY,
                            BokiDocumentsProvider.ROOT_ID
                        )
                        val intent = Intent(Intent.ACTION_VIEW).apply {
                            setDataAndType(rootUri, DocumentsContract.Root.MIME_TYPE_ITEM)
                            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        }
                        startActivity(intent)
                        result.success(true)
                    } catch (_: Exception) {
                        val fallback = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
                            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        }
                        startActivity(fallback)
                        result.success(true)
                    }
                }
                "notifySafChanged" -> {
                    val uri = DocumentsContract.buildRootsUri(BokiDocumentsProvider.AUTHORITY)
                    contentResolver.notifyChange(uri, null)
                    result.success(true)
                }
                else -> result.notImplemented()
            }
        }
    }

    @Suppress("DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_PICK_FILE) {
            val cb = pendingPickResult
            pendingPickResult = null
            if (resultCode == Activity.RESULT_OK && data?.data != null) {
                try {
                    val uri = data.data!!
                    val bytes = contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    val name = uri.lastPathSegment ?: "selected.bin"
                    cb?.success(mapOf("name" to name, "bytes" to bytes))
                } catch (e: Exception) {
                    cb?.error("READ_ERR", e.message, null)
                }
            } else {
                cb?.success(null)
            }
        } else if (requestCode == REQ_AUTH_DEVICE) {
            val cb = pendingAuthResult
            pendingAuthResult = null
            cb?.success(resultCode == Activity.RESULT_OK)
        }
    }

    private fun getOrCreateHardwareKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = ks.getEntry(KEYSTORE_ALIAS, null) as? KeyStore.SecretKeyEntry
        if (existing != null) return existing.secretKey

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            KEYSTORE_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    private fun saveEncryptedSecret(plain: String) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateHardwareKey())
        val iv = cipher.iv
        val ct = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
            .putString("iv", Base64.encodeToString(iv, Base64.NO_WRAP))
            .putString("ct", Base64.encodeToString(ct, Base64.NO_WRAP))
            .apply()
    }

    private fun loadEncryptedSecret(): String? {
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val ivB64 = prefs.getString("iv", null) ?: return null
        val ctB64 = prefs.getString("ct", null) ?: return null
        val iv = Base64.decode(ivB64, Base64.NO_WRAP)
        val ct = Base64.decode(ctB64, Base64.NO_WRAP)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateHardwareKey(), GCMParameterSpec(128, iv))
        return String(cipher.doFinal(ct), Charsets.UTF_8)
    }
}

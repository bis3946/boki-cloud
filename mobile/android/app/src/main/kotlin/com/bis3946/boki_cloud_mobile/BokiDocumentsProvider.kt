package com.bis3946.boki_cloud_mobile

import android.database.Cursor
import android.database.MatrixCursor
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract.Document
import android.provider.DocumentsContract.Root
import android.provider.DocumentsProvider
import android.webkit.MimeTypeMap
import java.io.File
import java.io.FileNotFoundException

/**
 * Native Android Storage Access Framework (SAF) Virtual SSD Provider.
 * Exposes "Boki Cloud (1.0 PB SSD)" directly inside Android's system Files app,
 * Obsidian, media players, and document pickers — ZERO root required.
 */
class BokiDocumentsProvider : DocumentsProvider() {

    companion object {
        const val AUTHORITY = "com.bis3946.boki_cloud_mobile.documents"
        const val ROOT_ID = "boki_cloud_ssd"
        const val VIRTUAL_CAPACITY_BYTES = 1125899906842624L // 1.0 PiB (1.1 PB decimal)

        private val DEFAULT_ROOT_PROJECTION = arrayOf(
            Root.COLUMN_ROOT_ID,
            Root.COLUMN_MIME_TYPES,
            Root.COLUMN_FLAGS,
            Root.COLUMN_ICON,
            Root.COLUMN_TITLE,
            Root.COLUMN_SUMMARY,
            Root.COLUMN_DOCUMENT_ID,
            Root.COLUMN_AVAILABLE_BYTES,
            Root.COLUMN_CAPACITY_BYTES
        )

        private val DEFAULT_DOCUMENT_PROJECTION = arrayOf(
            Document.COLUMN_DOCUMENT_ID,
            Document.COLUMN_MIME_TYPE,
            Document.COLUMN_DISPLAY_NAME,
            Document.COLUMN_LAST_MODIFIED,
            Document.COLUMN_FLAGS,
            Document.COLUMN_SIZE
        )
    }

    private lateinit var baseDir: File

    override fun onCreate(): Boolean {
        val ctx = context ?: return false
        baseDir = File(ctx.filesDir, "boki_ssd_root")
        if (!baseDir.exists()) {
            baseDir.mkdirs()
        }
        seedKnowledgeBaseSkeleton()
        return true
    }

    private fun seedKnowledgeBaseSkeleton() {
        val kb = File(baseDir, "Boki-Cloud-Knowledge-Base")
        listOf(
            ".obsidian",
            "00-Inbox",
            "10-Knowledge-Core",
            "20-Research",
            "30-Projects",
            "40-Encrypted-Media",
            "90-Architecture"
        ).forEach { File(kb, it).mkdirs() }

        val welcome = File(kb, "00-Inbox/WELCOME-BOKI-CLOUD.md")
        if (!welcome.exists()) {
            welcome.writeText(
                "# Boki Cloud — Sovereign 1.0 PB Virtual SSD (Android SAF)\n\n" +
                    "Mounted natively via Android Storage Access Framework (`DocumentsProvider`).\n" +
                    "Import your `boki-cloud-recovery-kit.enc` inside the Boki Cloud app to sync zero-knowledge encrypted chunks with Desktop Linux & Windows.\n"
            )
        }
    }

    private fun computeUsedBytes(dir: File): Long {
        var total = 0L
        dir.walkTopDown().forEach { f ->
            if (f.isFile) total += f.length()
        }
        return total
    }

    override fun queryRoots(projection: Array<out String>?): Cursor {
        val result = MatrixCursor(projection ?: DEFAULT_ROOT_PROJECTION)
        val used = computeUsedBytes(baseDir)
        val row = result.newRow()
        row.add(Root.COLUMN_ROOT_ID, ROOT_ID)
        row.add(Root.COLUMN_MIME_TYPES, "*/*")
        row.add(
            Root.COLUMN_FLAGS,
            Root.FLAG_SUPPORTS_CREATE or Root.FLAG_SUPPORTS_IS_CHILD
        )
        row.add(Root.COLUMN_ICON, R.mipmap.ic_launcher)
        row.add(Root.COLUMN_TITLE, "Boki Cloud (1.0 PB SSD)")
        row.add(Root.COLUMN_SUMMARY, "Zero-Knowledge Sovereign SSD & Knowledge Base")
        row.add(Root.COLUMN_DOCUMENT_ID, getDocIdForFile(baseDir))
        row.add(Root.COLUMN_AVAILABLE_BYTES, (VIRTUAL_CAPACITY_BYTES - used).coerceAtLeast(0L))
        row.add(Root.COLUMN_CAPACITY_BYTES, VIRTUAL_CAPACITY_BYTES)
        return result
    }

    override fun queryDocument(documentId: String?, projection: Array<out String>?): Cursor {
        val result = MatrixCursor(projection ?: DEFAULT_DOCUMENT_PROJECTION)
        val file = getFileForDocId(documentId ?: ROOT_ID)
        includeFile(result, file)
        return result
    }

    override fun queryChildDocuments(
        parentDocumentId: String?,
        projection: Array<out String>?,
        sortOrder: String?
    ): Cursor {
        val result = MatrixCursor(projection ?: DEFAULT_DOCUMENT_PROJECTION)
        val parent = getFileForDocId(parentDocumentId ?: ROOT_ID)
        parent.listFiles()?.sortedWith(compareBy<File> { !it.isDirectory }.thenBy { it.name.lowercase() })
            ?.forEach { child -> includeFile(result, child) }
        return result
    }

    override fun openDocument(
        documentId: String?,
        mode: String?,
        signal: CancellationSignal?
    ): ParcelFileDescriptor {
        val file = getFileForDocId(documentId ?: throw FileNotFoundException("Missing documentId"))
        val accessMode = ParcelFileDescriptor.parseMode(mode ?: "r")
        return ParcelFileDescriptor.open(file, accessMode)
    }

    override fun createDocument(
        parentDocumentId: String?,
        mimeType: String?,
        displayName: String?
    ): String {
        val parent = getFileForDocId(parentDocumentId ?: ROOT_ID)
        val safeName = (displayName ?: "Untitled").replace("/", "_")
        val target = File(parent, safeName)
        if (Document.MIME_TYPE_DIR == mimeType) {
            if (!target.exists() && !target.mkdirs()) {
                throw FileNotFoundException("Failed to create folder $safeName")
            }
        } else {
            if (!target.exists() && !target.createNewFile()) {
                throw FileNotFoundException("Failed to create file $safeName")
            }
        }
        return getDocIdForFile(target)
    }

    override fun deleteDocument(documentId: String?) {
        val file = getFileForDocId(documentId ?: throw FileNotFoundException("Missing documentId"))
        if (file == baseDir) throw FileNotFoundException("Cannot delete root SSD")
        if (!file.deleteRecursively()) {
            throw FileNotFoundException("Failed to delete ${file.name}")
        }
    }

    override fun renameDocument(documentId: String?, displayName: String?): String {
        val file = getFileForDocId(documentId ?: throw FileNotFoundException("Missing documentId"))
        val newFile = File(file.parentFile, (displayName ?: file.name).replace("/", "_"))
        if (!file.renameTo(newFile)) {
            throw FileNotFoundException("Failed to rename ${file.name}")
        }
        return getDocIdForFile(newFile)
    }

    override fun isChildDocument(parentDocumentId: String?, documentId: String?): Boolean {
        if (parentDocumentId == null || documentId == null) return false
        val parent = getFileForDocId(parentDocumentId).canonicalPath
        val child = getFileForDocId(documentId).canonicalPath
        return child == parent || child.startsWith("$parent/")
    }

    private fun getDocIdForFile(file: File): String {
        val rootPath = baseDir.canonicalPath
        val fullPath = file.canonicalPath
        return if (fullPath == rootPath) {
            ROOT_ID
        } else {
            "$ROOT_ID:${fullPath.removePrefix("$rootPath/")}"
        }
    }

    private fun getFileForDocId(docId: String): File {
        if (docId == ROOT_ID) return baseDir
        val rel = docId.removePrefix("$ROOT_ID:")
        val target = File(baseDir, rel).canonicalFile
        if (!target.path.startsWith(baseDir.canonicalPath)) {
            throw SecurityException("Path traversal blocked: $docId")
        }
        if (!target.exists()) {
            throw FileNotFoundException("Document not found: $docId")
        }
        return target
    }

    private fun getMimeType(file: File): String {
        if (file.isDirectory) return Document.MIME_TYPE_DIR
        val ext = file.extension.lowercase()
        if (ext == "md" || ext == "markdown") return "text/markdown"
        if (ext == "json") return "application/json"
        return MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "application/octet-stream"
    }

    private fun includeFile(result: MatrixCursor, file: File) {
        var flags = 0
        if (file.isDirectory) {
            flags = flags or Document.FLAG_DIR_SUPPORTS_CREATE
        } else if (file.canWrite()) {
            flags = flags or Document.FLAG_SUPPORTS_WRITE
        }
        if (file != baseDir) {
            flags = flags or Document.FLAG_SUPPORTS_DELETE or Document.FLAG_SUPPORTS_RENAME
        }

        val displayName = if (file == baseDir) "Boki Cloud SSD" else file.name
        val row = result.newRow()
        row.add(Document.COLUMN_DOCUMENT_ID, getDocIdForFile(file))
        row.add(Document.COLUMN_MIME_TYPE, getMimeType(file))
        row.add(Document.COLUMN_DISPLAY_NAME, displayName)
        row.add(Document.COLUMN_LAST_MODIFIED, file.lastModified())
        row.add(Document.COLUMN_FLAGS, flags)
        row.add(Document.COLUMN_SIZE, if (file.isFile) file.length() else 0L)
    }
}

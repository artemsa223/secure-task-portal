package com.appsec.taskportal.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/*
 * v1 HARDENED - addresses SEC-03 (Secure File Upload Handling).
 *
 * Changes from v0:
 *  - The original filename is NEVER used to build the storage path.
 *    Only its extension is extracted (and checked against an
 *    allow-list); the file is stored under a freshly generated UUID
 *    name. This removes the path-traversal vector entirely (there is
 *    no user-controlled path segment left to escape with "../").
 *  - Only a small allow-list of extensions is accepted. Anything else
 *    is rejected with a clear IllegalArgumentException before any I/O
 *    happens.
 *  - The resolved target path is additionally verified to still be
 *    inside the configured upload directory (defense in depth, in
 *    case the allow-list or extraction logic is ever weakened later).
 *  - Request-level size limits are enforced separately in
 *    application.properties (spring.servlet.multipart.max-file-size).
 *
 * The original (user-supplied) filename is preserved separately as
 * display-only metadata (StoredFile.sanitizedOriginalName) so the UI
 * can still show something meaningful - it is HTML-escaped wherever
 * it is rendered (Thymeleaf's default th:text behaviour) and is never
 * used again for filesystem access.
 */
@Service
public class FileStorageService {

    private static final Set<String> ALLOWED_EXTENSIONS = Set.of(
            "pdf", "txt", "md", "png", "jpg", "jpeg", "docx", "csv"
    );

    @Value("${app.upload-dir}")
    private String uploadDir;

    public record StoredFile(String absolutePath, String sanitizedOriginalName) {
    }

    public StoredFile store(MultipartFile file) throws IOException {
        String originalName = file.getOriginalFilename();
        if (originalName == null || originalName.isBlank()) {
            throw new IllegalArgumentException("Uploaded file must have a name.");
        }

        // Only ever look at the extension of the supplied name - never
        // use any other part of it to build a filesystem path.
        String extension = extractExtension(originalName);
        if (!ALLOWED_EXTENSIONS.contains(extension.toLowerCase())) {
            throw new IllegalArgumentException(
                    "File type ." + extension + " is not allowed. Allowed types: " + ALLOWED_EXTENSIONS);
        }

        Path baseDir = Paths.get(uploadDir).toAbsolutePath().normalize();
        Files.createDirectories(baseDir);

        String safeStoredName = UUID.randomUUID() + "." + extension.toLowerCase();
        Path target = baseDir.resolve(safeStoredName).normalize();

        // Defense in depth: confirm we have not somehow escaped the
        // intended directory before writing anything to disk.
        if (!target.startsWith(baseDir)) {
            throw new IllegalArgumentException("Resolved upload path is outside the allowed directory.");
        }

        file.transferTo(target);

        // Display-only: strip to a basename with no path separators so
        // the original name can be shown in the UI without reintroducing
        // any path-traversal meaning. It is rendered escaped (th:text).
        String displayName = sanitizeForDisplay(originalName);
        return new StoredFile(target.toString(), displayName);
    }

    private static String extractExtension(String filename) {
        int dot = filename.lastIndexOf('.');
        if (dot < 0 || dot == filename.length() - 1) {
            throw new IllegalArgumentException("Uploaded file must have a file extension.");
        }
        return filename.substring(dot + 1);
    }

    private static String sanitizeForDisplay(String originalName) {
        String base = originalName.replace("\\", "/");
        int lastSlash = base.lastIndexOf('/');
        if (lastSlash >= 0) {
            base = base.substring(lastSlash + 1);
        }
        // Keep only a conservative character set for display purposes.
        return base.replaceAll("[^A-Za-z0-9._-]", "_");
    }
}

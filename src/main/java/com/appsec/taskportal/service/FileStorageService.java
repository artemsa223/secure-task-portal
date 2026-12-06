package com.appsec.taskportal.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/*
 * SEC-03 Secure File Upload Handling.
 *
 * Kept from v1 (verified): files are stored under a random UUID name, the
 * user-supplied filename is never used to build a path, and the target is
 * checked to stay inside the upload directory.
 *
 * Changed in v2 after independent verification:
 *  - Extension-only allow-list (v1) was bypassable: a file named
 *    "payload.png" containing HTML/script or an executable was accepted
 *    because only the name was checked. v2 also checks the file's
 *    content signature ("magic bytes") matches the claimed type, and
 *    rejects binary content in text types.
 *  - Empty files are rejected and size is re-checked here (defence in
 *    depth, independent of the multipart configuration).
 *  - Validation failures throw InvalidUploadException, which the
 *    controller turns into a user-facing message. v1's code comment
 *    claimed the controller "surfaces a clear error" but it actually let
 *    IllegalArgumentException escape as an HTTP 500.
 *  - Error messages no longer echo the user-supplied extension.
 *  - Downloads/deletes re-validate that the stored path is inside the
 *    upload directory before touching the filesystem.
 */
@Service
public class FileStorageService {

    private static final Logger log = LoggerFactory.getLogger(FileStorageService.class);

    public static final long MAX_BYTES = 5L * 1024 * 1024;

    private static final byte[] PDF = "%PDF-".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] PNG = {(byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
    private static final byte[] JPG = {(byte) 0xFF, (byte) 0xD8, (byte) 0xFF};
    private static final byte[] ZIP = {0x50, 0x4B, 0x03, 0x04}; // .docx is a ZIP container
    private static final byte[] TEXT = new byte[0];             // marker: text type, no signature

    private static final Map<String, byte[]> ALLOWED_TYPES = Map.of(
            "pdf", PDF,
            "png", PNG,
            "jpg", JPG,
            "jpeg", JPG,
            "docx", ZIP,
            "txt", TEXT,
            "md", TEXT,
            "csv", TEXT
    );

    public static final String ALLOWED_DESCRIPTION = "PDF, PNG, JPG, DOCX, TXT, MD, CSV";

    @Value("${app.upload-dir}")
    private String uploadDir;

    public record StoredFile(String absolutePath, String sanitizedOriginalName) {
    }

    public StoredFile store(MultipartFile file) throws IOException {
        if (file == null || file.isEmpty()) {
            throw new InvalidUploadException("Please choose a non-empty file to upload.");
        }
        if (file.getSize() > MAX_BYTES) {
            throw new InvalidUploadException("File is too large. The maximum size is 5 MB.");
        }

        String originalName = file.getOriginalFilename();
        if (originalName == null || originalName.isBlank()) {
            throw new InvalidUploadException("Uploaded file must have a name.");
        }

        String extension = extractExtension(originalName);
        byte[] signature = ALLOWED_TYPES.get(extension);
        if (signature == null) {
            throw new InvalidUploadException("File type not allowed. Allowed types: " + ALLOWED_DESCRIPTION + ".");
        }

        byte[] header;
        try (InputStream in = file.getInputStream()) {
            header = in.readNBytes(8192);
        }
        if (!contentMatches(signature, header)) {
            throw new InvalidUploadException("File content does not match its ." + extension + " extension.");
        }

        Path baseDir = baseDir();
        Files.createDirectories(baseDir);

        String safeStoredName = UUID.randomUUID() + "." + extension;
        Path target = baseDir.resolve(safeStoredName).normalize();
        if (!target.startsWith(baseDir)) {
            throw new InvalidUploadException("Upload rejected.");
        }

        try (InputStream in = file.getInputStream()) {
            Files.copy(in, target);
        }

        return new StoredFile(target.toString(), sanitizeForDisplay(originalName));
    }

    /** Returns the stored file only if it is inside the upload directory and exists. */
    public Resource loadAsResource(String storedPath) {
        Path path = insideBaseDirOrNull(storedPath);
        if (path == null || !Files.isRegularFile(path)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        return new FileSystemResource(path);
    }

    public void deleteQuietly(String storedPath) {
        Path path = insideBaseDirOrNull(storedPath);
        if (path == null) {
            return;
        }
        try {
            Files.deleteIfExists(path);
        } catch (IOException e) {
            log.warn("Could not delete stored file {}", path.getFileName());
        }
    }

    private Path baseDir() {
        return Paths.get(uploadDir).toAbsolutePath().normalize();
    }

    private Path insideBaseDirOrNull(String storedPath) {
        if (storedPath == null) {
            return null;
        }
        Path path = Paths.get(storedPath).toAbsolutePath().normalize();
        return path.startsWith(baseDir()) ? path : null;
    }

    private static boolean contentMatches(byte[] signature, byte[] header) {
        if (signature == TEXT) {
            for (byte b : header) {
                if (b == 0) {
                    return false; // NUL byte => binary content disguised as text
                }
            }
            return true;
        }
        return header.length >= signature.length
                && Arrays.equals(Arrays.copyOf(header, signature.length), signature);
    }

    private static String extractExtension(String filename) {
        int dot = filename.lastIndexOf('.');
        if (dot < 0 || dot == filename.length() - 1) {
            throw new InvalidUploadException("Uploaded file must have a file extension.");
        }
        return filename.substring(dot + 1).toLowerCase(Locale.ROOT);
    }

    private static String sanitizeForDisplay(String originalName) {
        String base = originalName.replace("\\", "/");
        int lastSlash = base.lastIndexOf('/');
        if (lastSlash >= 0) {
            base = base.substring(lastSlash + 1);
        }
        base = base.replaceAll("[^A-Za-z0-9._-]", "_");
        return base.length() > 120 ? base.substring(base.length() - 120) : base;
    }
}

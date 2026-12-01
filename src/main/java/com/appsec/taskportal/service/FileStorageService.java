package com.appsec.taskportal.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/*
 * v0 BASELINE - intentionally naive file storage.
 * Known gaps (to be fixed in v1):
 *  - original filename is trusted as-is (path traversal risk, e.g. "../../x").
 *  - no file type / extension allow-list (could upload .jsp, .exe, etc. -
 *    not directly executable here since files aren't served from a
 *    servlet-mapped path, but still an unrestricted-upload weakness).
 *  - no file size limit beyond Spring Boot's default.
 *  - no malware/content scanning.
 */
@Service
public class FileStorageService {

    @Value("${app.upload-dir}")
    private String uploadDir;

    public String store(MultipartFile file) throws IOException {
        Path dir = Paths.get(uploadDir);
        Files.createDirectories(dir);

        String filename = file.getOriginalFilename(); // trusted as-is in v0
        Path target = dir.resolve(filename);
        file.transferTo(target);
        return target.toString();
    }
}

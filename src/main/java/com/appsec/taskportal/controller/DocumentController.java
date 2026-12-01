package com.appsec.taskportal.controller;

import com.appsec.taskportal.model.Document;
import com.appsec.taskportal.model.Task;
import com.appsec.taskportal.model.User;
import com.appsec.taskportal.repository.DocumentRepository;
import com.appsec.taskportal.repository.TaskRepository;
import com.appsec.taskportal.repository.UserRepository;
import com.appsec.taskportal.service.FileStorageService;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.file.Paths;

@Controller
@RequestMapping("/tasks/{taskId}/documents")
public class DocumentController {

    private final DocumentRepository documentRepository;
    private final TaskRepository taskRepository;
    private final UserRepository userRepository;
    private final FileStorageService fileStorageService;

    public DocumentController(DocumentRepository documentRepository, TaskRepository taskRepository,
                               UserRepository userRepository, FileStorageService fileStorageService) {
        this.documentRepository = documentRepository;
        this.taskRepository = taskRepository;
        this.userRepository = userRepository;
        this.fileStorageService = fileStorageService;
    }

    @PostMapping(consumes = "multipart/form-data")
    public String upload(@PathVariable Long taskId, @RequestParam MultipartFile file, Authentication auth) throws IOException {
        Task task = taskRepository.findById(taskId).orElseThrow();
        User current = userRepository.findByUsername(auth.getName());

        String storedPath = fileStorageService.store(file);

        Document doc = new Document();
        doc.setOriginalFilename(file.getOriginalFilename());
        doc.setStoredPath(storedPath);
        doc.setTask(task);
        doc.setUploadedBy(current);
        documentRepository.save(doc);

        return "redirect:/tasks/" + taskId;
    }

    // v0 BASELINE gap: no check that the requested document belongs to a
    // task the current user is allowed to see (same IDOR family as tasks).
    @GetMapping("/{docId}")
    @ResponseBody
    public ResponseEntity<Resource> download(@PathVariable Long taskId, @PathVariable Long docId) {
        Document doc = documentRepository.findById(docId).orElseThrow();
        Resource resource = new FileSystemResource(Paths.get(doc.getStoredPath()));
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + doc.getOriginalFilename() + "\"")
                .body(resource);
    }
}

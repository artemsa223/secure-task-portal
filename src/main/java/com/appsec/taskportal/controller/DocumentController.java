package com.appsec.taskportal.controller;

import com.appsec.taskportal.model.Document;
import com.appsec.taskportal.model.Task;
import com.appsec.taskportal.model.User;
import com.appsec.taskportal.repository.DocumentRepository;
import com.appsec.taskportal.repository.UserRepository;
import com.appsec.taskportal.service.FileStorageService;
import com.appsec.taskportal.service.InvalidUploadException;
import com.appsec.taskportal.service.SecurityAuditLogger;
import com.appsec.taskportal.service.TaskAccessService;
import org.springframework.core.io.Resource;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/*
 * SEC-01 (authorization) + SEC-03 (file upload/download).
 *
 * v2 changes after independent verification:
 *  - Upload validation errors are caught and shown to the user. (v1's
 *    comment claimed this, but an IllegalArgumentException escaped as an
 *    HTTP 500 - a claim not supported by the code.)
 *  - Download checks that the document belongs to the task in the URL
 *    (v1 ignored {taskId}, so /tasks/1/documents/7 served a document of
 *    task 2 to anyone allowed to see task 2 - harmless for authorization
 *    but a broken object reference), and a missing document returns the
 *    same 403 as a forbidden one.
 *  - Download is always served as application/octet-stream with an
 *    RFC 6266-encoded Content-Disposition (v1 concatenated the filename
 *    into the header by hand), and only from inside the upload directory.
 */
@Controller
@RequestMapping("/tasks/{taskId}/documents")
public class DocumentController {

    private final DocumentRepository documentRepository;
    private final UserRepository userRepository;
    private final FileStorageService fileStorageService;
    private final TaskAccessService taskAccessService;
    private final SecurityAuditLogger audit;

    public DocumentController(DocumentRepository documentRepository, UserRepository userRepository,
                              FileStorageService fileStorageService, TaskAccessService taskAccessService,
                              SecurityAuditLogger audit) {
        this.documentRepository = documentRepository;
        this.userRepository = userRepository;
        this.fileStorageService = fileStorageService;
        this.taskAccessService = taskAccessService;
        this.audit = audit;
    }

    @PostMapping(consumes = "multipart/form-data")
    public String upload(@PathVariable Long taskId, @RequestParam(required = false) MultipartFile file,
                         Authentication auth, RedirectAttributes redirect) throws IOException {
        User current = currentUser(auth);
        Task task = taskAccessService.loadAccessibleTask(taskId, current);

        FileStorageService.StoredFile stored;
        try {
            stored = fileStorageService.store(file);
        } catch (InvalidUploadException e) {
            audit.warn("UPLOAD_REJECTED", current.getUsername(), "task=" + taskId + " reason=" + e.getMessage());
            redirect.addFlashAttribute("error", e.getMessage());
            return "redirect:/tasks/" + taskId;
        }

        Document doc = new Document();
        doc.setOriginalFilename(stored.sanitizedOriginalName());
        doc.setStoredPath(stored.absolutePath());
        doc.setTask(task);
        doc.setUploadedBy(current);
        documentRepository.save(doc);

        audit.event("UPLOAD_ACCEPTED", current.getUsername(), "task=" + taskId + " doc=" + doc.getId());
        redirect.addFlashAttribute("success", "File uploaded.");
        return "redirect:/tasks/" + taskId;
    }

    @GetMapping("/{docId}")
    @ResponseBody
    public ResponseEntity<Resource> download(@PathVariable Long taskId, @PathVariable Long docId,
                                             Authentication auth) {
        User current = currentUser(auth);
        Document doc = documentRepository.findById(docId)
                .orElseThrow(() -> new AccessDeniedException("Not authorized"));
        taskAccessService.assertCanAccess(current, doc.getTask());
        if (!Objects.equals(doc.getTask().getId(), taskId)) {
            throw new AccessDeniedException("Document does not belong to this task");
        }

        Resource resource = fileStorageService.loadAsResource(doc.getStoredPath());
        ContentDisposition disposition = ContentDisposition.attachment()
                .filename(doc.getOriginalFilename(), StandardCharsets.UTF_8)
                .build();

        audit.event("DOWNLOAD", current.getUsername(), "task=" + taskId + " doc=" + docId);
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .header(HttpHeaders.CONTENT_DISPOSITION, disposition.toString())
                .body(resource);
    }

    private User currentUser(Authentication auth) {
        User user = userRepository.findByUsername(auth.getName());
        if (user == null) {
            throw new AccessDeniedException("Unknown user");
        }
        return user;
    }
}

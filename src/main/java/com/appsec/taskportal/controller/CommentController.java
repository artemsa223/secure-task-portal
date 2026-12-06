package com.appsec.taskportal.controller;

import com.appsec.taskportal.model.Comment;
import com.appsec.taskportal.model.Task;
import com.appsec.taskportal.model.User;
import com.appsec.taskportal.repository.CommentRepository;
import com.appsec.taskportal.repository.UserRepository;
import com.appsec.taskportal.service.SecurityAuditLogger;
import com.appsec.taskportal.service.TaskAccessService;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/*
 * v2 REMEDIATION.
 *
 * Finding (v1, Failed claim for SEC-01): v1 added the team check to
 * viewing tasks and downloading documents, but NOT here. Any logged-in
 * user could POST /tasks/{otherTeamTaskId}/comments (with their own valid
 * CSRF token) and write into another team's task. v2 loads the task via
 * TaskAccessService, so the same 403 applies.
 *
 * Also adds server-side validation: comments must be non-blank and at
 * most 1000 characters (the DB column length; v1 let longer input fail
 * with a 500). Output encoding (SEC-02) stays in the template (th:text).
 */
@Controller
@RequestMapping("/tasks/{taskId}/comments")
public class CommentController {

    static final int MAX_LENGTH = 1000;

    private final CommentRepository commentRepository;
    private final UserRepository userRepository;
    private final TaskAccessService taskAccessService;
    private final SecurityAuditLogger audit;

    public CommentController(CommentRepository commentRepository, UserRepository userRepository,
                             TaskAccessService taskAccessService, SecurityAuditLogger audit) {
        this.commentRepository = commentRepository;
        this.userRepository = userRepository;
        this.taskAccessService = taskAccessService;
        this.audit = audit;
    }

    @PostMapping
    public String addComment(@PathVariable Long taskId, @RequestParam(required = false) String content,
                             Authentication auth, RedirectAttributes redirect) {
        User current = userRepository.findByUsername(auth.getName());
        if (current == null) {
            throw new AccessDeniedException("Unknown user");
        }
        Task task = taskAccessService.loadAccessibleTask(taskId, current);

        String clean = content == null ? "" : content.trim();
        if (clean.isEmpty() || clean.length() > MAX_LENGTH) {
            redirect.addFlashAttribute("error", "Comments must be between 1 and " + MAX_LENGTH + " characters.");
            return "redirect:/tasks/" + taskId;
        }

        Comment comment = new Comment();
        comment.setContent(clean);
        comment.setTask(task);
        comment.setAuthor(current);
        commentRepository.save(comment);

        audit.event("COMMENT_ADDED", current.getUsername(), "task=" + taskId);
        return "redirect:/tasks/" + taskId;
    }
}

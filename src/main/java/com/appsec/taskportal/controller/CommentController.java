package com.appsec.taskportal.controller;

import com.appsec.taskportal.model.Comment;
import com.appsec.taskportal.model.Task;
import com.appsec.taskportal.model.User;
import com.appsec.taskportal.repository.CommentRepository;
import com.appsec.taskportal.repository.TaskRepository;
import com.appsec.taskportal.repository.UserRepository;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;

/*
 * v0 BASELINE - intentional gap: comment content is stored and rendered
 * as-is. The task-detail.html template uses th:utext (unescaped) for
 * comment content, so a comment containing <script>...</script> will
 * execute for anyone who views the task (stored XSS - SEC-04 target).
 * To be fixed in v1 by switching to escaped output (th:text) and/or
 * sanitising input.
 */
@Controller
@RequestMapping("/tasks/{taskId}/comments")
public class CommentController {

    private final CommentRepository commentRepository;
    private final TaskRepository taskRepository;
    private final UserRepository userRepository;

    public CommentController(CommentRepository commentRepository, TaskRepository taskRepository,
                              UserRepository userRepository) {
        this.commentRepository = commentRepository;
        this.taskRepository = taskRepository;
        this.userRepository = userRepository;
    }

    @PostMapping
    public String addComment(@PathVariable Long taskId, @RequestParam String content, Authentication auth) {
        Task task = taskRepository.findById(taskId).orElseThrow();
        User current = userRepository.findByUsername(auth.getName());

        Comment comment = new Comment();
        comment.setContent(content);
        comment.setTask(task);
        comment.setAuthor(current);
        commentRepository.save(comment);

        return "redirect:/tasks/" + taskId;
    }
}

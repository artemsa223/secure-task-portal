package com.appsec.taskportal.controller;

import com.appsec.taskportal.model.Role;
import com.appsec.taskportal.model.Task;
import com.appsec.taskportal.model.User;
import com.appsec.taskportal.repository.TaskRepository;
import com.appsec.taskportal.repository.UserRepository;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Objects;

/*
 * v1 HARDENED - addresses SEC-01 (Authorization / IDOR).
 *
 * viewTask(id) now checks that the requesting user's team matches the
 * task's team before returning it, unless the user is an ADMIN. In v0
 * this check was entirely absent, allowing any authenticated user to
 * view any task by guessing/incrementing its numeric ID.
 */
@Controller
@RequestMapping("/tasks")
public class TaskController {

    private final TaskRepository taskRepository;
    private final UserRepository userRepository;

    public TaskController(TaskRepository taskRepository, UserRepository userRepository) {
        this.taskRepository = taskRepository;
        this.userRepository = userRepository;
    }

    @GetMapping
    public String listTasks(Model model, Authentication auth) {
        User current = userRepository.findByUsername(auth.getName());
        List<Task> tasks = current.getRole() == Role.ADMIN
                ? taskRepository.findAll()
                : taskRepository.findByTeamId(current.getTeam().getId());
        model.addAttribute("tasks", tasks);
        model.addAttribute("currentUser", current);
        return "tasks";
    }

    @GetMapping("/{id}")
    public String viewTask(@PathVariable Long id, Model model, Authentication auth) {
        Task task = taskRepository.findById(id).orElseThrow();
        User current = userRepository.findByUsername(auth.getName());

        assertCanAccessTask(current, task);

        model.addAttribute("task", task);
        model.addAttribute("currentUser", current);
        return "task-detail";
    }

    @PostMapping("/new")
    public String createTask(@RequestParam String title,
                              @RequestParam String description,
                              Authentication auth) {
        User current = userRepository.findByUsername(auth.getName());
        Task task = new Task();
        task.setTitle(title);
        task.setDescription(description);
        task.setTeam(current.getTeam());
        task.setCreatedBy(current);
        taskRepository.save(task);
        return "redirect:/tasks";
    }

    /**
     * SEC-01: an ADMIN may access any task; any other user must belong
     * to the same team as the task. Throws AccessDeniedException (mapped
     * by Spring Security to a 403) rather than leaking whether the task
     * ID exists via a different error type.
     */
    public static void assertCanAccessTask(User current, Task task) {
        if (current.getRole() == Role.ADMIN) {
            return;
        }
        if (current.getTeam() == null || !Objects.equals(current.getTeam().getId(), task.getTeam().getId())) {
            throw new AccessDeniedException("Not authorized to access this task");
        }
    }
}

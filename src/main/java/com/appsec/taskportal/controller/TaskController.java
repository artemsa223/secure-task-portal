package com.appsec.taskportal.controller;

import com.appsec.taskportal.model.Task;
import com.appsec.taskportal.model.User;
import com.appsec.taskportal.repository.TaskRepository;
import com.appsec.taskportal.repository.UserRepository;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/*
 * v0 BASELINE - intentional gap:
 * viewTask(id) loads ANY task by its numeric ID with no check that the
 * current user's team matches the task's team. A logged-in member of
 * Team Alpha can simply change the id in the URL to view Team Beta's
 * tasks, comments and documents. This is the target of SEC-02
 * (authorization / IDOR) for independent verification, to be fixed in v1.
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
        List<Task> tasks = current.getTeam() != null
                ? taskRepository.findByTeamId(current.getTeam().getId())
                : taskRepository.findAll(); // admin sees all
        model.addAttribute("tasks", tasks);
        model.addAttribute("currentUser", current);
        return "tasks";
    }

    @GetMapping("/{id}")
    public String viewTask(@PathVariable Long id, Model model, Authentication auth) {
        Task task = taskRepository.findById(id).orElseThrow();
        model.addAttribute("task", task);
        model.addAttribute("currentUser", userRepository.findByUsername(auth.getName()));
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
}

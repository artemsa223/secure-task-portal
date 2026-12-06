package com.appsec.taskportal.controller;

import com.appsec.taskportal.model.Document;
import com.appsec.taskportal.model.Role;
import com.appsec.taskportal.model.Task;
import com.appsec.taskportal.model.Team;
import com.appsec.taskportal.model.User;
import com.appsec.taskportal.repository.TaskRepository;
import com.appsec.taskportal.repository.TeamRepository;
import com.appsec.taskportal.repository.UserRepository;
import com.appsec.taskportal.service.FileStorageService;
import com.appsec.taskportal.service.SecurityAuditLogger;
import com.appsec.taskportal.service.TaskAccessService;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/*
 * SEC-01 Authorization (team isolation) + task CRUD.
 *
 * v2 changes after independent verification:
 *  - All task-scoped access goes through TaskAccessService, which returns
 *    an identical 403 for missing and foreign task IDs (no ID oracle).
 *  - Task creation: v1 set task.team = current user's team, which is null
 *    for ADMIN; the NOT NULL constraint then failed with HTTP 500, so the
 *    admin could not create tasks at all. v2 requires the admin to choose
 *    an existing team; for everyone else the team is ALWAYS taken from the
 *    server-side user record and any submitted teamId is ignored (prevents
 *    a member from planting tasks in another team via a tampered form).
 *  - Server-side input validation (length limits, non-blank title,
 *    status allow-list) instead of relying on HTML 'required'.
 *  - New update (status) and delete operations. Delete is restricted to
 *    ADMIN or a MANAGER of the task's own team (role check via
 *    @PreAuthorize + team check in TaskAccessService.canManage).
 */
@Controller
@RequestMapping("/tasks")
public class TaskController {

    public static final List<String> STATUSES = List.of("OPEN", "IN_PROGRESS", "DONE");
    static final int MAX_TITLE = 200;
    static final int MAX_DESCRIPTION = 2000;

    private final TaskRepository taskRepository;
    private final UserRepository userRepository;
    private final TeamRepository teamRepository;
    private final TaskAccessService taskAccessService;
    private final FileStorageService fileStorageService;
    private final SecurityAuditLogger audit;

    public TaskController(TaskRepository taskRepository, UserRepository userRepository,
                          TeamRepository teamRepository, TaskAccessService taskAccessService,
                          FileStorageService fileStorageService, SecurityAuditLogger audit) {
        this.taskRepository = taskRepository;
        this.userRepository = userRepository;
        this.teamRepository = teamRepository;
        this.taskAccessService = taskAccessService;
        this.fileStorageService = fileStorageService;
        this.audit = audit;
    }

    @GetMapping
    public String listTasks(Model model, Authentication auth) {
        User current = currentUser(auth);
        List<Task> tasks;
        if (current.getRole() == Role.ADMIN) {
            tasks = new ArrayList<>(taskRepository.findAll());
        } else if (current.getTeam() != null) {
            tasks = new ArrayList<>(taskRepository.findByTeamId(current.getTeam().getId()));
        } else {
            tasks = new ArrayList<>();
        }
        tasks.sort(Comparator.comparing(Task::getId).reversed());

        model.addAttribute("tasks", tasks);
        model.addAttribute("currentUser", current);
        model.addAttribute("countOpen", tasks.stream().filter(t -> "OPEN".equals(t.getStatus())).count());
        model.addAttribute("countInProgress", tasks.stream().filter(t -> "IN_PROGRESS".equals(t.getStatus())).count());
        model.addAttribute("countDone", tasks.stream().filter(t -> "DONE".equals(t.getStatus())).count());
        if (current.getRole() == Role.ADMIN) {
            model.addAttribute("teams", teamRepository.findAll());
        }
        return "tasks";
    }

    @GetMapping("/{id}")
    public String viewTask(@PathVariable Long id, Model model, Authentication auth) {
        User current = currentUser(auth);
        Task task = taskAccessService.loadAccessibleTask(id, current);

        model.addAttribute("task", task);
        model.addAttribute("currentUser", current);
        model.addAttribute("canManage", TaskAccessService.canManage(current, task));
        model.addAttribute("statuses", STATUSES);
        model.addAttribute("allowedTypes", FileStorageService.ALLOWED_DESCRIPTION);
        return "task-detail";
    }

    @PostMapping("/new")
    public String createTask(@RequestParam(required = false) String title,
                             @RequestParam(required = false) String description,
                             @RequestParam(required = false) Long teamId,
                             Authentication auth, RedirectAttributes redirect) {
        User current = currentUser(auth);

        String cleanTitle = title == null ? "" : title.trim();
        String cleanDescription = description == null ? "" : description.trim();
        if (cleanTitle.isEmpty() || cleanTitle.length() > MAX_TITLE) {
            redirect.addFlashAttribute("error", "Title is required and must be at most " + MAX_TITLE + " characters.");
            return "redirect:/tasks";
        }
        if (cleanDescription.length() > MAX_DESCRIPTION) {
            redirect.addFlashAttribute("error", "Description must be at most " + MAX_DESCRIPTION + " characters.");
            return "redirect:/tasks";
        }

        Team team;
        if (current.getRole() == Role.ADMIN) {
            team = teamId == null ? null : teamRepository.findById(teamId).orElse(null);
            if (team == null) {
                redirect.addFlashAttribute("error", "Please choose a valid team for the new task.");
                return "redirect:/tasks";
            }
        } else {
            team = current.getTeam(); // never trust a client-supplied teamId
            if (team == null) {
                throw new AccessDeniedException("User has no team");
            }
        }

        Task task = new Task();
        task.setTitle(cleanTitle);
        task.setDescription(cleanDescription);
        task.setTeam(team);
        task.setCreatedBy(current);
        taskRepository.save(task);

        audit.event("TASK_CREATED", current.getUsername(), "task=" + task.getId() + " team=" + team.getId());
        redirect.addFlashAttribute("success", "Task created.");
        return "redirect:/tasks";
    }

    @PostMapping("/{id}/status")
    public String updateStatus(@PathVariable Long id, @RequestParam(required = false) String status,
                               Authentication auth, RedirectAttributes redirect) {
        User current = currentUser(auth);
        Task task = taskAccessService.loadAccessibleTask(id, current);

        if (status == null || !STATUSES.contains(status)) {
            redirect.addFlashAttribute("error", "Invalid status.");
            return "redirect:/tasks/" + id;
        }
        task.setStatus(status);
        taskRepository.save(task);

        audit.event("TASK_STATUS_CHANGED", current.getUsername(), "task=" + id + " status=" + status);
        redirect.addFlashAttribute("success", "Status updated.");
        return "redirect:/tasks/" + id;
    }

    @PostMapping("/{id}/delete")
    @PreAuthorize("hasAnyRole('ADMIN', 'MANAGER')")
    public String deleteTask(@PathVariable Long id, @RequestParam(required = false) String confirm,
                             Authentication auth, RedirectAttributes redirect) {
        User current = currentUser(auth);
        Task task = taskAccessService.loadAccessibleTask(id, current);
        if (!TaskAccessService.canManage(current, task)) {
            throw new AccessDeniedException("Not allowed to delete this task");
        }
        if (!"yes".equals(confirm)) {
            redirect.addFlashAttribute("error", "Tick the confirmation box to delete this task.");
            return "redirect:/tasks/" + id;
        }

        List<String> storedFiles = task.getDocuments().stream().map(Document::getStoredPath).toList();
        taskRepository.delete(task);
        storedFiles.forEach(fileStorageService::deleteQuietly);

        audit.event("TASK_DELETED", current.getUsername(), "task=" + id);
        redirect.addFlashAttribute("success", "Task deleted.");
        return "redirect:/tasks";
    }

    private User currentUser(Authentication auth) {
        User user = userRepository.findByUsername(auth.getName());
        if (user == null) {
            throw new AccessDeniedException("Unknown user");
        }
        return user;
    }
}

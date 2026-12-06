package com.appsec.taskportal.service;

import com.appsec.taskportal.model.Role;
import com.appsec.taskportal.model.Task;
import com.appsec.taskportal.model.User;
import com.appsec.taskportal.repository.TaskRepository;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;

import java.util.Objects;

/*
 * v2 REMEDIATION - single place for task-level authorization (SEC-01).
 *
 * v1 put the team check in a static helper on TaskController and called
 * it from some endpoints only. Independent verification showed:
 *  - CommentController never called it, so a member could POST comments
 *    to another team's task (IDOR on a write operation - Failed claim).
 *  - findById(..).orElseThrow() raised NoSuchElementException (HTTP 500)
 *    for non-existent IDs but AccessDeniedException (HTTP 403) for other
 *    teams' tasks, so the response code revealed which IDs exist -
 *    contradicting the v1 comment that claimed it "does not leak whether
 *    the task ID exists".
 *
 * v2 routes every task-scoped endpoint (view, status update, delete,
 * comments, documents) through loadAccessibleTask(), which returns the
 * SAME AccessDeniedException (403) for "does not exist" and "not yours".
 */
@Service
public class TaskAccessService {

    private final TaskRepository taskRepository;

    public TaskAccessService(TaskRepository taskRepository) {
        this.taskRepository = taskRepository;
    }

    public Task loadAccessibleTask(Long taskId, User user) {
        Task task = taskRepository.findById(taskId)
                .orElseThrow(() -> new AccessDeniedException("Not authorized to access this task"));
        assertCanAccess(user, task);
        return task;
    }

    public void assertCanAccess(User user, Task task) {
        if (!canAccess(user, task)) {
            throw new AccessDeniedException("Not authorized to access this task");
        }
    }

    /** ADMIN may access every task; anyone else only tasks of their own team. */
    public static boolean canAccess(User user, Task task) {
        if (user == null || task == null) {
            return false;
        }
        if (user.getRole() == Role.ADMIN) {
            return true;
        }
        return user.getTeam() != null
                && task.getTeam() != null
                && Objects.equals(user.getTeam().getId(), task.getTeam().getId());
    }

    /** Destructive operations: ADMIN, or a MANAGER of the task's own team. */
    public static boolean canManage(User user, Task task) {
        if (user == null || task == null) {
            return false;
        }
        if (user.getRole() == Role.ADMIN) {
            return true;
        }
        return user.getRole() == Role.MANAGER && canAccess(user, task);
    }
}

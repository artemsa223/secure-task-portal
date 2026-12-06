package com.appsec.taskportal.controller;

import com.appsec.taskportal.service.SecurityAuditLogger;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.servlet.FlashMap;
import org.springframework.web.servlet.support.RequestContextUtils;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/*
 * v2 ADDITION - consistent, non-leaky error handling.
 *
 *  - AccessDeniedException from any controller (including @PreAuthorize)
 *    -> HTTP 403 + generic page, and an audit log entry.
 *  - Oversized uploads -> user-friendly message instead of a 500.
 * Everything else falls through to Spring Boot's error page, configured
 * in application.properties to never include stack traces or exception
 * messages.
 */
@ControllerAdvice
public class GlobalExceptionHandler {

    private static final Pattern TASK_PATH = Pattern.compile("^/tasks/(\\d+)/");

    private final SecurityAuditLogger audit;

    public GlobalExceptionHandler(SecurityAuditLogger audit) {
        this.audit = audit;
    }

    @ExceptionHandler(AccessDeniedException.class)
    public String handleAccessDenied(HttpServletRequest request, HttpServletResponse response) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        audit.warn("ACCESS_DENIED", auth != null ? auth.getName() : null,
                request.getMethod() + " " + request.getRequestURI());
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        return "error-403";
    }

    @ExceptionHandler(MaxUploadSizeExceededException.class)
    public String handleTooLarge(HttpServletRequest request) {
        Matcher m = TASK_PATH.matcher(request.getRequestURI());
        if (m.find()) {
            FlashMap flash = RequestContextUtils.getOutputFlashMap(request);
            flash.put("error", "File is too large. The maximum size is 5 MB.");
            return "redirect:/tasks/" + m.group(1);
        }
        return "redirect:/tasks";
    }
}

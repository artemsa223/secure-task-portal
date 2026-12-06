package com.appsec.taskportal.controller;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.RequestMapping;

/*
 * Generic 403 page - no information about why access was denied or
 * whether the resource exists.
 *
 * v2 fix: v1 used @GetMapping. When Spring Security denies a POST (e.g. a
 * missing/invalid CSRF token) it FORWARDS the original POST to this URL,
 * which then failed with 405 Method Not Allowed instead of the 403 page.
 * @RequestMapping accepts every method.
 */
@Controller
public class ErrorPagesController {

    @RequestMapping("/error/403")
    public String accessDenied(HttpServletResponse response) {
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        return "error-403";
    }
}

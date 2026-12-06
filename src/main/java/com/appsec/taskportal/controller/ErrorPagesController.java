package com.appsec.taskportal.controller;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/*
 * v1 HARDENED - supports SEC-01's access-denied handling configured in
 * SecurityConfig (.accessDeniedPage("/error/403")). Returns a generic
 * message with no information about why access was denied or whether
 * the underlying resource exists, to avoid leaking data to an attacker
 * probing IDs.
 */
@Controller
public class ErrorPagesController {

    @GetMapping("/error/403")
    public String accessDenied() {
        return "error-403";
    }
}

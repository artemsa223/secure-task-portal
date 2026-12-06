package com.appsec.taskportal.config;

import com.appsec.taskportal.service.LoginAttemptService;
import com.appsec.taskportal.service.SecurityAuditLogger;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;

/*
 * v2 ADDITION - login success/failure handlers.
 *
 * Feed LoginAttemptService (brute-force lockout) and the security audit
 * log. Both outcomes of a failed login (wrong password, unknown user,
 * locked account) redirect to the same /login?error page with the same
 * generic message, so the response does not reveal which case occurred.
 */
public final class AuthEventHandlers {

    private AuthEventHandlers() {
    }

    @Component
    public static class LoginFailureHandler extends SimpleUrlAuthenticationFailureHandler {

        private final LoginAttemptService loginAttemptService;
        private final SecurityAuditLogger audit;

        public LoginFailureHandler(LoginAttemptService loginAttemptService, SecurityAuditLogger audit) {
            super("/login?error");
            this.loginAttemptService = loginAttemptService;
            this.audit = audit;
        }

        @Override
        public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
                                            AuthenticationException exception) throws IOException, ServletException {
            String username = request.getParameter("username");
            if (exception instanceof LockedException) {
                audit.warn("LOGIN_BLOCKED_LOCKED", username, "attempt during lockout window");
            } else {
                loginAttemptService.loginFailed(username);
                if (loginAttemptService.isBlocked(username)) {
                    audit.warn("ACCOUNT_LOCKED", username,
                            LoginAttemptService.MAX_ATTEMPTS + " consecutive failures");
                } else {
                    audit.warn("LOGIN_FAILURE", username, exception.getClass().getSimpleName());
                }
            }
            super.onAuthenticationFailure(request, response, exception);
        }
    }

    @Component
    public static class LoginSuccessHandler extends SimpleUrlAuthenticationSuccessHandler {

        private final LoginAttemptService loginAttemptService;
        private final SecurityAuditLogger audit;

        public LoginSuccessHandler(LoginAttemptService loginAttemptService, SecurityAuditLogger audit) {
            super("/tasks");
            setAlwaysUseDefaultTargetUrl(true);
            this.loginAttemptService = loginAttemptService;
            this.audit = audit;
        }

        @Override
        public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                            Authentication authentication) throws IOException, ServletException {
            loginAttemptService.loginSucceeded(authentication.getName());
            audit.event("LOGIN_SUCCESS", authentication.getName(), "-");
            super.onAuthenticationSuccess(request, response, authentication);
        }
    }
}

package com.appsec.taskportal.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.security.web.header.writers.StaticHeadersWriter;
import org.springframework.security.web.session.HttpSessionEventPublisher;

/*
 * v2 VERIFIED / REMEDIATED SECURITY CONFIG.
 *
 * Kept from v1 (verified working): CSRF protection, session fixation
 * protection, 15-minute idle timeout, 1 concurrent session per user.
 *
 * Changed in v2 after independent verification:
 *  - H2 console: v1 left /h2-console/** open to unauthenticated users AND
 *    excluded it from CSRF ("documented exception"). The console runs
 *    arbitrary SQL with the blank 'sa' password. v2 disables the console
 *    (spring.h2.console.enabled=false) and removes both exceptions.
 *  - Logout: v1 enabled CSRF but the UI still used a GET link to /logout.
 *    With CSRF enabled Spring Security only accepts POST /logout, so the
 *    link did not log the user out. v2 uses a POST form (CSRF-protected),
 *    invalidates the session and deletes the JSESSIONID cookie.
 *  - Brute force: v1 declared lockout out of scope. v2 adds
 *    LoginAttemptService + custom success/failure handlers.
 *  - Security headers: v1 declared CSP out of scope. v2 adds a strict
 *    Content-Security-Policy (no inline script, 'self' only) as defence in
 *    depth for SEC-02 (XSS), plus Referrer-Policy, Permissions-Policy and
 *    explicit X-Frame-Options DENY (clickjacking).
 *  - Method security enabled so destructive endpoints can be restricted
 *    by role (@PreAuthorize on task deletion).
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity
public class SecurityConfig {

    static final String CONTENT_SECURITY_POLICY =
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            + "font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public HttpSessionEventPublisher httpSessionEventPublisher() {
        return new HttpSessionEventPublisher();
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http,
                                           AuthEventHandlers.LoginSuccessHandler successHandler,
                                           AuthEventHandlers.LoginFailureHandler failureHandler) throws Exception {
        http
            .csrf(csrf -> csrf
                .csrfTokenRequestHandler(new CsrfTokenRequestAttributeHandler())
            )
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/login", "/css/**", "/error", "/error/**").permitAll()
                .anyRequest().authenticated()
            )
            .formLogin(form -> form
                .loginPage("/login")
                .successHandler(successHandler)
                .failureHandler(failureHandler)
                .permitAll()
            )
            .logout(logout -> logout
                .logoutUrl("/logout")
                .logoutSuccessUrl("/login?logout")
                .invalidateHttpSession(true)
                .clearAuthentication(true)
                .deleteCookies("JSESSIONID")
            )
            .sessionManagement(session -> session
                .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
                .sessionFixation(fixation -> fixation.migrateSession())
                .invalidSessionUrl("/login?expired")
                .maximumSessions(1)
                .expiredUrl("/login?expired")
            )
            .headers(headers -> headers
                .contentSecurityPolicy(csp -> csp.policyDirectives(CONTENT_SECURITY_POLICY))
                .frameOptions(frame -> frame.deny())
                .referrerPolicy(referrer -> referrer.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.SAME_ORIGIN))
                .addHeaderWriter(new StaticHeadersWriter("Permissions-Policy",
                        "camera=(), microphone=(), geolocation=(), payment=()"))
            )
            .exceptionHandling(exceptions -> exceptions
                .accessDeniedPage("/error/403")
            );

        return http.build();
    }
}

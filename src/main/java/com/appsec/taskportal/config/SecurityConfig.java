package com.appsec.taskportal.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.security.web.session.HttpSessionEventPublisher;

/*
 * v1 HARDENED SECURITY CONFIG - addresses SEC-04 (Session Management &
 * CSRF Protection) from the project's security requirements.
 *
 * Changes from v0:
 *  - CSRF protection is ENABLED for all application endpoints. It is
 *    deliberately ignored only for /h2-console/** (a third-party admin
 *    console used solely for local development, which cannot submit
 *    Spring Security's CSRF token) - this is a scoped, documented
 *    exception, not a blanket disable.
 *  - Session fixation protection (session ID changed on login) is
 *    explicit, sessions are capped at 1 concurrent session per user,
 *    and an inactive session now expires (see
 *    server.servlet.session.timeout in application.properties) and
 *    redirects to /login?expired instead of silently failing.
 *
 * SEC-01 (Authorization/IDOR) is addressed at the controller level
 * (TaskController, DocumentController), not here, because the access
 * check depends on business data (task.team vs current user's team)
 * that Spring Security's URL-based rules cannot express cleanly.
 *
 * Remaining, consciously out-of-scope for this iteration (documented
 * for the report's "limitations" discussion): account lockout /
 * brute-force protection on login, and explicit security response
 * headers (CSP, HSTS) - these were not part of the 4 security user
 * stories selected for this project's scope.
 */
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    // Required so Spring Security's SessionRegistry is notified when a
    // session is destroyed (e.g. logout), keeping the maximumSessions(1)
    // concurrency control in SecurityFilterChain accurate.
    @Bean
    public HttpSessionEventPublisher httpSessionEventPublisher() {
        return new HttpSessionEventPublisher();
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .csrf(csrf -> csrf
                .csrfTokenRequestHandler(new CsrfTokenRequestAttributeHandler())
                .ignoringRequestMatchers("/h2-console/**")
            )
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/login", "/css/**", "/h2-console/**").permitAll()
                .anyRequest().authenticated()
            )
            .headers(headers -> headers.frameOptions(frame -> frame.disable())) // needed for h2-console
            .formLogin(form -> form
                .loginPage("/login")
                .defaultSuccessUrl("/tasks", true)
                .permitAll()
            )
            .logout(logout -> logout.logoutSuccessUrl("/login?logout"))
            .sessionManagement(session -> session
                .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
                .sessionFixation(fixation -> fixation.migrateSession())
                .invalidSessionUrl("/login?expired")
                .maximumSessions(1)
                .expiredUrl("/login?expired")
            )
            .exceptionHandling(exceptions -> exceptions
                .accessDeniedPage("/error/403")
            );

        return http.build();
    }
}

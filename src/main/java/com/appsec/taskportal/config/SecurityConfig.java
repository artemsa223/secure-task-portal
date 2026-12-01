package com.appsec.taskportal.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;

/*
 * v0 BASELINE SECURITY CONFIG - intentionally minimal.
 *
 * Known gaps left in this baseline for the project's SSDLC exercise
 * (to be addressed/hardened in v1, then independently verified in v2):
 *  - CSRF protection is disabled.
 *  - Authorization is only enforced at the "authenticated or not" level;
 *    there is no role- or team-based access control on /tasks/** or
 *    /documents/** (relies entirely on controller logic, which in v0
 *    does not check team ownership -> IDOR).
 *  - No account lockout / brute-force protection on the login form.
 *  - No explicit session fixation / timeout configuration beyond Spring
 *    Security defaults.
 *  - No security headers (CSP, X-Frame-Options, etc.) configured.
 */
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .csrf(AbstractHttpConfigurer::disable)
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
            .logout(logout -> logout.logoutSuccessUrl("/login?logout"));

        return http.build();
    }
}

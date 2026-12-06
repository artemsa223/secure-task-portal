package com.appsec.taskportal.service;

import com.appsec.taskportal.model.User;
import com.appsec.taskportal.repository.UserRepository;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

/*
 * v2: the returned UserDetails is marked as locked while
 * LoginAttemptService reports the username as blocked. Spring Security's
 * DaoAuthenticationProvider checks the lock flag before verifying the
 * password, so no password is tested during the lock window.
 */
@Service
public class AppUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;
    private final LoginAttemptService loginAttemptService;

    public AppUserDetailsService(UserRepository userRepository, LoginAttemptService loginAttemptService) {
        this.userRepository = userRepository;
        this.loginAttemptService = loginAttemptService;
    }

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        User user = userRepository.findByUsername(username);
        if (user == null) {
            // Message is not shown to the user (Spring hides it behind a
            // generic BadCredentialsException), so no enumeration.
            throw new UsernameNotFoundException("User not found");
        }
        return org.springframework.security.core.userdetails.User
                .withUsername(user.getUsername())
                .password(user.getPassword())
                .roles(user.getRole().name())
                .accountLocked(loginAttemptService.isBlocked(user.getUsername()))
                .build();
    }
}

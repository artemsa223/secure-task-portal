package com.appsec.taskportal.service;

import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;

/*
 * v2 ADDITION - brute-force protection on the login form.
 *
 * v1 explicitly left "account lockout / brute-force protection" out of
 * scope; DAST and manual testing confirmed unlimited password guessing
 * was possible. v2 locks a username for LOCK_DURATION after MAX_ATTEMPTS
 * consecutive failed logins.
 *
 *  - The key is the submitted username (normalised), whether or not the
 *    account exists, so the lockout behaviour itself does not reveal
 *    which usernames are valid.
 *  - While locked, AppUserDetailsService marks the account as locked and
 *    Spring Security rejects the login BEFORE checking the password, so
 *    a correct guess during the lock window is not confirmed.
 *  - A successful login clears the counter.
 *
 * Known limitation (documented residual risk): state is in-memory, so it
 * resets on restart and is per-instance; and per-username lockout lets an
 * attacker deliberately lock a victim out for 15 minutes (DoS trade-off).
 */
@Service
public class LoginAttemptService {

    public static final int MAX_ATTEMPTS = 5;
    public static final Duration LOCK_DURATION = Duration.ofMinutes(15);
    private static final int MAX_TRACKED = 10_000;

    private final ConcurrentHashMap<String, Attempt> attempts = new ConcurrentHashMap<>();
    private final Clock clock = Clock.systemUTC();

    private record Attempt(int failures, Instant lockedUntil) {
    }

    public void loginFailed(String username) {
        String key = normalize(username);
        Instant now = clock.instant();
        if (attempts.size() > MAX_TRACKED) {
            attempts.entrySet().removeIf(e -> !isLocked(e.getValue(), now));
        }
        attempts.compute(key, (k, current) -> {
            if (current != null && isLocked(current, now)) {
                return current; // already locked - do not extend the window
            }
            int failures = (current == null || current.lockedUntil() != null) ? 1 : current.failures() + 1;
            Instant lockedUntil = failures >= MAX_ATTEMPTS ? now.plus(LOCK_DURATION) : null;
            return new Attempt(failures, lockedUntil);
        });
    }

    public void loginSucceeded(String username) {
        attempts.remove(normalize(username));
    }

    public boolean isBlocked(String username) {
        Attempt attempt = attempts.get(normalize(username));
        return attempt != null && isLocked(attempt, clock.instant());
    }

    private static boolean isLocked(Attempt attempt, Instant now) {
        return attempt.lockedUntil() != null && now.isBefore(attempt.lockedUntil());
    }

    private static String normalize(String username) {
        if (username == null) {
            return "";
        }
        String key = username.trim().toLowerCase(Locale.ROOT);
        return key.length() > 100 ? key.substring(0, 100) : key;
    }
}

# Secure Task & Document Portal — CA3 AppSec Project

A small internal task/document management tool used as the subject
application for the Application Security (COMPH4013) CA3 project.

## What it does

- Users belong to a **Team** and have a **Role**: ADMIN, MANAGER, MEMBER.
- Users can create and view **Tasks** scoped to their team.
- Each task supports **Comments** and **Document uploads**.
- Authentication is via Spring Security form login; passwords are
  BCrypt-hashed.

## Demo accounts (synthetic data, seeded on first run)

| Username        | Password          | Role    | Team       |
|-----------------|-------------------|---------|------------|
| admin           | AdminPass123!     | ADMIN   | (none)     |
| manager.alpha   | ManagerPass123!   | MANAGER | Team Alpha |
| member.alpha    | MemberPass123!    | MEMBER  | Team Alpha |
| member.beta     | MemberPass123!    | MEMBER  | Team Beta  |

These are local demo credentials only, used for isolated local testing.

## Running locally

```bash
./mvnw spring-boot:run
```

Then visit <http://localhost:8080>.

The H2 web console is **disabled** in v2 (it was exposed without login in v1).

### Running the regression tests

```bash
mvn test
```

`src/test/java/com/appsec/taskportal/SecurityRegressionTest.java` runs
positive and negative tests for every security requirement against an
isolated in-memory database (it does not touch `./data` or `./uploads`).

### Security audit log

Security events (logins, failures, lockouts, access denials, uploads,
deletes) are written by the `SECURITY_AUDIT` logger to `logs/taskportal.log`.

## Version history (S-SDLC exercise)

- **v0 (this branch/tag)** —  functional baseline, **before**
  dedicated security hardening. Known, intentional gaps are documented
  inline in the code (see comments in `SecurityConfig`, `FileStorageService`,
  `TaskController`, `CommentController`) and are the basis for the
  project's security user stories and verification plan:
  - CSRF protection disabled.
  - No team/role-based authorization on task/document access (IDOR).
  - Stored XSS via unescaped comment rendering.
  - Unrestricted file upload (trusted filename, no type/size allow-list).
  - No session timeout / account lockout configuration.
- **v1** — the documented security
  requirements.
- **v2 (this branch)** — after independent verification, remediation of
  confirmed findings, and regression testing. See "v2 changes" below.

## Scope note

This application uses only synthetic data and runs on local/isolated
infrastructure. No third-party systems are tested.

## v2 changes (verification findings → remediation)

| ID | Finding in v1 | v2 remediation | Regression test |
|----|----------------------------------------|----------------|-----------------|
| F-01 | Comments could be posted to another team's task (SEC-01 check missing in `CommentController`) | All task-scoped endpoints go through `TaskAccessService` | T-01e |
| F-02 | Non-existent task IDs gave 500, foreign IDs gave 403 → ID enumeration (contradicts AI claim) | Missing and forbidden both return the same 403 | T-01d |
| F-03 | Admin could not create tasks (team = null → 500) | Admin must pick a valid team; others always use their own team (tampered `teamId` ignored) | T-06a/b, T-01i |
| F-04 | Extension-only allow-list: HTML/executables accepted if renamed to `.png`; validation errors surfaced as 500 (AI comment claimed otherwise) | Magic-byte content check, empty-file rejection, user-facing errors | T-03a–d |
| F-05 | Logout link was a GET; with CSRF on, users could not log out | CSRF-protected POST logout, session invalidated, cookie deleted | T-04c |
| F-06 | Document download ignored `{taskId}` in the URL; header built by string concatenation | Document must belong to the URL's task; RFC 6266 `Content-Disposition`, octet-stream | T-01g |
| F-07 | H2 console public and CSRF-exempt | Console disabled | T-04d |
| F-08 | No brute-force protection | 5 failures → 15-min lock, checked before the password; generic error message | T-07a–c |
| F-09 | No CSP / clickjacking / referrer headers | Strict CSP (`'self'`, no inline script), X-Frame-Options DENY, Referrer-Policy, Permissions-Policy | T-02b |
| F-10 | 403 page was GET-only → CSRF failures on POST showed 405; Whitelabel error page | `/error/403` accepts all methods; custom error page; stack traces/messages never included | — |
| — | MANAGER role had no meaning; no Update/Delete | Status update (team members) and delete (ADMIN or MANAGER of own team, `@PreAuthorize`) | T-05a–c, T-06c |
| — | No security event logging | `SECURITY_AUDIT` logger with CR/LF neutralisation (log injection) | — |

UI was also redesigned (shared layout, dashboard stats, cards, badges) using
only self-hosted CSS so it works under the strict CSP.

### Residual risks / limitations
- Lockout state is in-memory (resets on restart) and per-username lockout can be abused to lock a victim out for 15 minutes.
- No HTTPS locally, so HSTS and the cookie `Secure` flag are not enabled; both are required for any real deployment.
- Uploaded files are not malware-scanned; the magic-byte check verifies type, not safety of content.
- The H2 `sa` account has an empty password (acceptable only because the console is disabled and the DB is local).

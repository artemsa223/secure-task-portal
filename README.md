# Secure Task & Document Portal — CA3 AppSec Project (v0 baseline)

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

The H2 console is available at <http://localhost:8080/h2-console>
(JDBC URL: `jdbc:h2:file:./data/taskportal`).

## Version history (S-SDLC exercise)

- **v0 (this branch/tag)** — AI-generated functional baseline, **before**
  dedicated security hardening. Known, intentional gaps are documented
  inline in the code (see comments in `SecurityConfig`, `FileStorageService`,
  `TaskController`, `CommentController`) and are the basis for the
  project's security user stories and verification plan:
  - CSRF protection disabled.
  - No team/role-based authorization on task/document access (IDOR).
  - Stored XSS via unescaped comment rendering.
  - Unrestricted file upload (trusted filename, no type/size allow-list).
  - No session timeout / account lockout configuration.
- **v1** — after AI-assisted implementation of the documented security
  requirements.
- **v2** — after independent verification, remediation of confirmed
  findings, and regression testing.

## Scope note

This application uses only synthetic data and runs on local/isolated
infrastructure. No third-party systems are tested.

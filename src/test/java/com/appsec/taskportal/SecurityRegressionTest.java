package com.appsec.taskportal;

import com.appsec.taskportal.model.Document;
import com.appsec.taskportal.model.Task;
import com.appsec.taskportal.model.Team;
import com.appsec.taskportal.repository.CommentRepository;
import com.appsec.taskportal.repository.DocumentRepository;
import com.appsec.taskportal.repository.TaskRepository;
import com.appsec.taskportal.repository.TeamRepository;
import com.appsec.taskportal.repository.UserRepository;
import com.appsec.taskportal.service.LoginAttemptService;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.test.context.support.WithUserDetails;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.nio.file.Paths;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.logout;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.flash;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * v2 automated regression suite.
 *
 * Each test maps to a security requirement (SEC-xx) or a v2 finding
 * (F-xx) and contains a positive test (authorised behaviour works) and/or
 * a negative test (an attempt to bypass the control fails).
 *
 * Runs against an isolated in-memory H2 database seeded by DataSeeder,
 * and every test is rolled back (@Transactional), so tests are
 * independent and never touch ./data or ./uploads.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:regression;DB_CLOSE_DELAY=-1",
        "app.upload-dir=target/test-uploads"
})
class SecurityRegressionTest {

    private static final byte[] PNG_BYTES = {(byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0};

    @Autowired private MockMvc mvc;
    @Autowired private TaskRepository tasks;
    @Autowired private TeamRepository teams;
    @Autowired private UserRepository users;
    @Autowired private CommentRepository comments;
    @Autowired private DocumentRepository documents;
    @Autowired private LoginAttemptService loginAttempts;
    @Autowired private EntityManager em;

    private Task alphaTask;
    private Task betaTask;
    private Team teamBeta;

    @BeforeEach
    void loadSeedData() {
        alphaTask = tasks.findAll().stream().filter(t -> t.getTitle().equals("Draft Q1 roadmap")).findFirst().orElseThrow();
        betaTask = tasks.findAll().stream().filter(t -> t.getTitle().startsWith("Confidential")).findFirst().orElseThrow();
        teamBeta = teams.findAll().stream().filter(t -> t.getName().equals("Team Beta")).findFirst().orElseThrow();
    }

    @AfterEach
    void resetLockouts() {
        loginAttempts.loginSucceeded("member.alpha");
        loginAttempts.loginSucceeded("ghost.user");
    }

    // ------------------------------------------------------------------
    // SEC-01 Authorization / IDOR
    // ------------------------------------------------------------------

    @Test
    @DisplayName("T-01a SEC-01 positive: member can view own team's task")
    @WithUserDetails("member.beta")
    void memberCanViewOwnTeamTask() throws Exception {
        mvc.perform(get("/tasks/" + betaTask.getId())).andExpect(status().isOk());
    }

    @Test
    @DisplayName("T-01b SEC-01 negative: member cannot view another team's task (ID tampering)")
    @WithUserDetails("member.alpha")
    void memberCannotViewOtherTeamsTask() throws Exception {
        mvc.perform(get("/tasks/" + betaTask.getId()))
                .andExpect(status().isForbidden())
                .andExpect(content().string(not(containsString("Confidential client contract review"))));
    }

    @Test
    @DisplayName("T-01c SEC-01 positive: admin can view any team's task")
    @WithUserDetails("admin")
    void adminCanViewAnyTask() throws Exception {
        mvc.perform(get("/tasks/" + betaTask.getId())).andExpect(status().isOk());
    }

    @Test
    @DisplayName("T-01d F-02: non-existent task ID returns the same 403 as a forbidden one (no ID oracle)")
    @WithUserDetails("member.alpha")
    void nonExistentTaskIndistinguishableFromForbidden() throws Exception {
        mvc.perform(get("/tasks/999999")).andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("T-01e F-01: member cannot post a comment on another team's task")
    @WithUserDetails("member.alpha")
    void memberCannotCommentOnOtherTeamsTask() throws Exception {
        long before = comments.count();
        mvc.perform(post("/tasks/" + betaTask.getId() + "/comments").param("content", "planted").with(csrf()))
                .andExpect(status().isForbidden());
        assertThat(comments.count()).isEqualTo(before);
    }

    @Test
    @DisplayName("T-01f SEC-01 negative: member cannot download another team's document")
    @WithUserDetails("member.alpha")
    void memberCannotDownloadOtherTeamsDocument() throws Exception {
        Document doc = saveDocument(betaTask);
        mvc.perform(get("/tasks/" + betaTask.getId() + "/documents/" + doc.getId()))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("T-01g F-06: document ID must belong to the task in the URL")
    @WithUserDetails("admin")
    void documentMustBelongToTaskInUrl() throws Exception {
        Document doc = saveDocument(betaTask);
        mvc.perform(get("/tasks/" + alphaTask.getId() + "/documents/" + doc.getId()))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("T-01h SEC-01 negative: member cannot upload to another team's task")
    @WithUserDetails("member.alpha")
    void memberCannotUploadToOtherTeamsTask() throws Exception {
        MockMultipartFile file = new MockMultipartFile("file", "notes.txt", "text/plain", "hi".getBytes());
        mvc.perform(multipart("/tasks/" + betaTask.getId() + "/documents").file(file).with(csrf()))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("T-01i SEC-01: member cannot plant a task in another team via a tampered teamId")
    @WithUserDetails("member.alpha")
    void memberCannotCreateTaskInOtherTeam() throws Exception {
        mvc.perform(post("/tasks/new").param("title", "Planted task")
                        .param("teamId", String.valueOf(teamBeta.getId())).with(csrf()))
                .andExpect(redirectedUrl("/tasks"));
        Task created = tasks.findAll().stream().filter(t -> t.getTitle().equals("Planted task")).findFirst().orElseThrow();
        assertThat(created.getTeam().getName()).isEqualTo("Team Alpha");
    }

    // ------------------------------------------------------------------
    // Role-based delete (MANAGER / ADMIN only, own team)
    // ------------------------------------------------------------------

    @Test
    @DisplayName("T-05a negative: MEMBER cannot delete a task")
    @WithUserDetails("member.alpha")
    void memberCannotDeleteTask() throws Exception {
        mvc.perform(post("/tasks/" + alphaTask.getId() + "/delete").param("confirm", "yes").with(csrf()))
                .andExpect(status().isForbidden());
        assertThat(tasks.existsById(alphaTask.getId())).isTrue();
    }

    @Test
    @DisplayName("T-05b positive: MANAGER can delete own team's task")
    @WithUserDetails("manager.alpha")
    void managerCanDeleteOwnTeamTask() throws Exception {
        mvc.perform(post("/tasks/" + alphaTask.getId() + "/delete").param("confirm", "yes").with(csrf()))
                .andExpect(redirectedUrl("/tasks"));
        assertThat(tasks.existsById(alphaTask.getId())).isFalse();
    }

    @Test
    @DisplayName("T-05c negative: MANAGER cannot delete another team's task")
    @WithUserDetails("manager.alpha")
    void managerCannotDeleteOtherTeamsTask() throws Exception {
        mvc.perform(post("/tasks/" + betaTask.getId() + "/delete").param("confirm", "yes").with(csrf()))
                .andExpect(status().isForbidden());
        assertThat(tasks.existsById(betaTask.getId())).isTrue();
    }

    // ------------------------------------------------------------------
    // F-03 admin task creation + input validation
    // ------------------------------------------------------------------

    @Test
    @DisplayName("T-06a F-03 positive: admin creates a task for a chosen team (500 in v1)")
    @WithUserDetails("admin")
    void adminCanCreateTaskForTeam() throws Exception {
        mvc.perform(post("/tasks/new").param("title", "Admin task")
                        .param("teamId", String.valueOf(teamBeta.getId())).with(csrf()))
                .andExpect(redirectedUrl("/tasks"))
                .andExpect(flash().attributeExists("success"));
        assertThat(tasks.findAll()).anyMatch(t -> t.getTitle().equals("Admin task")
                && t.getTeam().getName().equals("Team Beta"));
    }

    @Test
    @DisplayName("T-06b F-03 negative: admin task without a valid team is rejected cleanly")
    @WithUserDetails("admin")
    void adminTaskWithoutTeamRejected() throws Exception {
        long before = tasks.count();
        mvc.perform(post("/tasks/new").param("title", "No team").with(csrf()))
                .andExpect(redirectedUrl("/tasks"))
                .andExpect(flash().attributeExists("error"));
        assertThat(tasks.count()).isEqualTo(before);
    }

    @Test
    @DisplayName("T-06c negative: invalid status value is rejected (allow-list)")
    @WithUserDetails("member.alpha")
    void invalidStatusRejected() throws Exception {
        mvc.perform(post("/tasks/" + alphaTask.getId() + "/status").param("status", "HACKED").with(csrf()))
                .andExpect(flash().attributeExists("error"));
        em.flush();
        em.clear();
        assertThat(tasks.findById(alphaTask.getId()).orElseThrow().getStatus()).isEqualTo("OPEN");

        mvc.perform(post("/tasks/" + alphaTask.getId() + "/status").param("status", "IN_PROGRESS").with(csrf()))
                .andExpect(flash().attributeExists("success"));
        em.flush();
        em.clear();
        assertThat(tasks.findById(alphaTask.getId()).orElseThrow().getStatus()).isEqualTo("IN_PROGRESS");
    }

    // ------------------------------------------------------------------
    // SEC-02 Stored XSS
    // ------------------------------------------------------------------

    @Test
    @DisplayName("T-02a SEC-02: script in a comment is rendered HTML-escaped, never as markup")
    @WithUserDetails("member.alpha")
    void commentIsHtmlEscaped() throws Exception {
        mvc.perform(post("/tasks/" + alphaTask.getId() + "/comments")
                        .param("content", "<script>alert('xss')</script>").with(csrf()))
                .andExpect(redirectedUrl("/tasks/" + alphaTask.getId()));
        em.flush();
        em.clear();

        mvc.perform(get("/tasks/" + alphaTask.getId()))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("&lt;script&gt;")))
                .andExpect(content().string(not(containsString("<script>alert("))));
    }

    @Test
    @DisplayName("T-02b SEC-02 defence in depth: strict CSP and other security headers are sent")
    void securityHeadersPresent() throws Exception {
        mvc.perform(get("/login"))
                .andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
                .andExpect(header().string("Content-Security-Policy", containsString("frame-ancestors 'none'")))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("Referrer-Policy", "same-origin"));
    }

    @Test
    @DisplayName("T-02c negative: blank and over-long comments are rejected")
    @WithUserDetails("member.alpha")
    void invalidCommentsRejected() throws Exception {
        long before = comments.count();
        mvc.perform(post("/tasks/" + alphaTask.getId() + "/comments").param("content", "   ").with(csrf()))
                .andExpect(flash().attributeExists("error"));
        mvc.perform(post("/tasks/" + alphaTask.getId() + "/comments").param("content", "a".repeat(1001)).with(csrf()))
                .andExpect(flash().attributeExists("error"));
        assertThat(comments.count()).isEqualTo(before);
    }

    // ------------------------------------------------------------------
    // SEC-03 File upload
    // ------------------------------------------------------------------

    @Test
    @DisplayName("T-03a SEC-03 positive: a valid PNG is accepted")
    @WithUserDetails("member.alpha")
    void validPngAccepted() throws Exception {
        long before = documents.count();
        MockMultipartFile file = new MockMultipartFile("file", "diagram.png", "image/png", PNG_BYTES);
        mvc.perform(multipart("/tasks/" + alphaTask.getId() + "/documents").file(file).with(csrf()))
                .andExpect(flash().attributeExists("success"));
        assertThat(documents.count()).isEqualTo(before + 1);
    }

    @Test
    @DisplayName("T-03b SEC-03 negative: disallowed extension (.exe) is rejected with a message, not a 500")
    @WithUserDetails("member.alpha")
    void disallowedExtensionRejected() throws Exception {
        long before = documents.count();
        MockMultipartFile file = new MockMultipartFile("file", "tool.exe", "application/octet-stream", new byte[]{0x4D, 0x5A, 1, 2});
        mvc.perform(multipart("/tasks/" + alphaTask.getId() + "/documents").file(file).with(csrf()))
                .andExpect(redirectedUrl("/tasks/" + alphaTask.getId()))
                .andExpect(flash().attributeExists("error"));
        assertThat(documents.count()).isEqualTo(before);
    }

    @Test
    @DisplayName("T-03c F-04: HTML disguised as .png (spoofed extension) is rejected")
    @WithUserDetails("member.alpha")
    void spoofedPngRejected() throws Exception {
        long before = documents.count();
        MockMultipartFile file = new MockMultipartFile("file", "photo.png", "image/png",
                "<html><script>alert(1)</script></html>".getBytes(StandardCharsets.UTF_8));
        mvc.perform(multipart("/tasks/" + alphaTask.getId() + "/documents").file(file).with(csrf()))
                .andExpect(flash().attributeExists("error"));
        assertThat(documents.count()).isEqualTo(before);
    }

    @Test
    @DisplayName("T-03d SEC-03 negative: path traversal filename cannot escape the upload directory")
    @WithUserDetails("member.alpha")
    void pathTraversalFilenameStoredSafely() throws Exception {
        MockMultipartFile file = new MockMultipartFile("file", "../../evil.txt", "text/plain", "hello".getBytes());
        mvc.perform(multipart("/tasks/" + alphaTask.getId() + "/documents").file(file).with(csrf()))
                .andExpect(flash().attributeExists("success"));

        Document saved = documents.findAll().stream()
                .filter(d -> d.getTask().getId().equals(alphaTask.getId())).reduce((a, b) -> b).orElseThrow();
        String uploadRoot = Paths.get("target/test-uploads").toAbsolutePath().normalize().toString();
        assertThat(Paths.get(saved.getStoredPath()).normalize().toString()).startsWith(uploadRoot);
        assertThat(Paths.get(saved.getStoredPath()).getFileName().toString())
                .matches("[0-9a-f\\-]{36}\\.txt");
        assertThat(saved.getOriginalFilename()).isEqualTo("evil.txt");
    }

    // ------------------------------------------------------------------
    // SEC-04 CSRF / session / authentication
    // ------------------------------------------------------------------

    @Test
    @DisplayName("T-04a SEC-04 negative: POST with a forged/invalid CSRF token is rejected with 403")
    @WithUserDetails("member.alpha")
    void postWithInvalidCsrfRejected() throws Exception {
        long before = comments.count();
        mvc.perform(post("/tasks/" + alphaTask.getId() + "/comments").param("content", "forged")
                        .with(csrf().useInvalidToken()))
                .andExpect(status().isForbidden());
        assertThat(comments.count()).isEqualTo(before);
    }

    /*
     * Observed during regression testing: when the session holds NO CSRF
     * token at all, Spring Security raises MissingCsrfTokenException and,
     * because invalidSessionUrl is configured, treats it as an expired
     * session (302 -> /login?expired) rather than a 403. The request is
     * still rejected and nothing is written - only the response differs.
     */
    @Test
    @DisplayName("T-04e SEC-04 negative: POST with no CSRF token is rejected (redirect, nothing saved)")
    @WithUserDetails("member.alpha")
    void postWithoutCsrfRejected() throws Exception {
        long before = comments.count();
        mvc.perform(post("/tasks/" + alphaTask.getId() + "/comments").param("content", "no token"))
                .andExpect(redirectedUrl("/login?expired"));
        assertThat(comments.count()).isEqualTo(before);
    }

    @Test
    @DisplayName("T-04b SEC-04: unauthenticated users are redirected to login")
    void anonymousRedirectedToLogin() throws Exception {
        mvc.perform(get("/tasks")).andExpect(status().is3xxRedirection());
    }

    @Test
    @DisplayName("T-04c F-05: logout via POST ends the session")
    @WithUserDetails("member.alpha")
    void logoutWorks() throws Exception {
        mvc.perform(logout()).andExpect(redirectedUrl("/login?logout")).andExpect(unauthenticated());
    }

    @Test
    @DisplayName("T-04d F-07: H2 console is not exposed")
    void h2ConsoleNotExposed() throws Exception {
        mvc.perform(get("/h2-console")).andExpect(status().is3xxRedirection()); // -> login, not the console
    }

    @Test
    @DisplayName("T-07a positive: correct credentials log in")
    void correctLoginSucceeds() throws Exception {
        mvc.perform(formLogin("/login").user("member.alpha").password("MemberPass123!"))
                .andExpect(authenticated().withUsername("member.alpha"));
    }

    @Test
    @DisplayName("T-07b F-08: account locks after 5 failed logins - even the correct password is refused")
    void bruteForceLockout() throws Exception {
        for (int i = 0; i < LoginAttemptService.MAX_ATTEMPTS; i++) {
            mvc.perform(formLogin("/login").user("member.alpha").password("wrong-" + i))
                    .andExpect(unauthenticated())
                    .andExpect(redirectedUrl("/login?error"));
        }
        mvc.perform(formLogin("/login").user("member.alpha").password("MemberPass123!"))
                .andExpect(unauthenticated())
                .andExpect(redirectedUrl("/login?error"));
    }

    @Test
    @DisplayName("T-07c: unknown usernames get the same generic failure (no user enumeration)")
    void unknownUserSameResponse() throws Exception {
        mvc.perform(formLogin("/login").user("ghost.user").password("whatever"))
                .andExpect(unauthenticated())
                .andExpect(redirectedUrl("/login?error"));
    }

    // ------------------------------------------------------------------

    private Document saveDocument(Task task) {
        Document doc = new Document();
        doc.setOriginalFilename("secret.txt");
        doc.setStoredPath(Paths.get("target/test-uploads/does-not-matter.txt").toAbsolutePath().toString());
        doc.setTask(task);
        doc.setUploadedBy(users.findByUsername("member.beta"));
        return documents.save(doc);
    }
}

package com.appsec.taskportal.config;

import com.appsec.taskportal.model.*;
import com.appsec.taskportal.repository.*;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

/*
 * Seeds synthetic demo data only - no real personal data.
 * Default passwords are for local demo/testing purposes only.
 */
@Component
public class DataSeeder implements CommandLineRunner {

    private final UserRepository userRepository;
    private final TeamRepository teamRepository;
    private final TaskRepository taskRepository;
    private final PasswordEncoder passwordEncoder;

    public DataSeeder(UserRepository userRepository, TeamRepository teamRepository,
                       TaskRepository taskRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.teamRepository = teamRepository;
        this.taskRepository = taskRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public void run(String... args) {
        if (userRepository.count() > 0) {
            return; // already seeded
        }

        Team teamAlpha = new Team();
        teamAlpha.setName("Team Alpha");
        teamRepository.save(teamAlpha);

        Team teamBeta = new Team();
        teamBeta.setName("Team Beta");
        teamRepository.save(teamBeta);

        User admin = newUser("admin", "AdminPass123!", Role.ADMIN, null);
        User managerAlpha = newUser("manager.alpha", "ManagerPass123!", Role.MANAGER, teamAlpha);
        User memberAlpha = newUser("member.alpha", "MemberPass123!", Role.MEMBER, teamAlpha);
        User memberBeta = newUser("member.beta", "MemberPass123!", Role.MEMBER, teamBeta);

        userRepository.save(admin);
        userRepository.save(managerAlpha);
        userRepository.save(memberAlpha);
        userRepository.save(memberBeta);

        Task t1 = new Task();
        t1.setTitle("Draft Q1 roadmap");
        t1.setDescription("Initial roadmap draft for Team Alpha.");
        t1.setTeam(teamAlpha);
        t1.setCreatedBy(managerAlpha);
        taskRepository.save(t1);

        Task t2 = new Task();
        t2.setTitle("Confidential client contract review");
        t2.setDescription("Sensitive - Team Beta only.");
        t2.setTeam(teamBeta);
        t2.setCreatedBy(memberBeta);
        taskRepository.save(t2);
    }

    private User newUser(String username, String rawPassword, Role role, Team team) {
        User user = new User();
        user.setUsername(username);
        user.setPassword(passwordEncoder.encode(rawPassword));
        user.setRole(role);
        user.setTeam(team);
        return user;
    }
}

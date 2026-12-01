package com.appsec.taskportal.repository;

import com.appsec.taskportal.model.Team;
import org.springframework.data.jpa.repository.JpaRepository;

public interface TeamRepository extends JpaRepository<Team, Long> {
}

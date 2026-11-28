package com.company.installapproval.domain;

import com.company.installapproval.domain.Enums.Decision;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface InstallRequestRepository extends JpaRepository<InstallRequest, Long> {
    List<InstallRequest> findAllByOrderByIdDesc();
    List<InstallRequest> findByFinalDecision(Decision decision);
    long countByFinalDecision(Decision decision);
}

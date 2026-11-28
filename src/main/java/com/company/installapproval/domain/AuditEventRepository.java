package com.company.installapproval.domain;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface AuditEventRepository extends JpaRepository<AuditEvent, Long> {
    List<AuditEvent> findByRequestIdOrderByIdAsc(Long requestId);
    List<AuditEvent> findAllByOrderByIdDesc();
}

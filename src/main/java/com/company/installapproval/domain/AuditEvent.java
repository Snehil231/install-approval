package com.company.installapproval.domain;

import jakarta.persistence.*;

import java.time.Instant;

/** Append-only audit trail. The app never updates or deletes these rows. */
@Entity
public class AuditEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private Instant timestamp;
    private Long requestId;
    private String actor;
    private String action;
    @Column(length = 2000)
    private String details;

    protected AuditEvent() {}

    public AuditEvent(Long requestId, String actor, String action, String details) {
        this.timestamp = Instant.now();
        this.requestId = requestId;
        this.actor = actor;
        this.action = action;
        this.details = details != null && details.length() > 2000 ? details.substring(0, 1997) + "..." : details;
    }

    public Long getId() { return id; }
    public Instant getTimestamp() { return timestamp; }
    public Long getRequestId() { return requestId; }
    public String getActor() { return actor; }
    public String getAction() { return action; }
    public String getDetails() { return details; }
}

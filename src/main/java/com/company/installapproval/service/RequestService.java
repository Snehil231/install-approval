package com.company.installapproval.service;

import com.company.installapproval.domain.*;
import com.company.installapproval.domain.Enums.Decision;
import com.company.installapproval.domain.Enums.Effect;
import com.company.installapproval.domain.Enums.Source;
import com.company.installapproval.engine.AssessmentEngine;
import com.company.installapproval.engine.AssessmentEngine.Assessment;
import com.company.installapproval.engine.AssessmentEngine.RequestInput;
import com.company.installapproval.intel.HttpThreatIntel;
import com.company.installapproval.intel.ThreatIntel;
import com.company.installapproval.policy.PolicyService;
import com.company.installapproval.policy.PolicyService.User;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class RequestService {

    private final InstallRequestRepository requests;
    private final AuditEventRepository audit;
    private final AssessmentEngine engine;
    private final PolicyService policy;
    private final ThreatIntel intel;

    public RequestService(InstallRequestRepository requests, AuditEventRepository audit,
                          AssessmentEngine engine, PolicyService policy, ThreatIntel intel) {
        this.requests = requests;
        this.audit = audit;
        this.engine = engine;
        this.policy = policy;
        this.intel = intel;
    }

    /** A new request. The requester's identity and department come from the directory (in production: SSO). */
    @Transactional
    public InstallRequest submit(String requesterUsername, String software, Source source,
                                 String sourceUrl, String version, String justification) {
        User user = policy.findUser(requesterUsername)
                .orElseThrow(() -> new IllegalArgumentException("Unknown requester: not in the corporate directory"));

        InstallRequest r = new InstallRequest();
        r.setCreatedAt(Instant.now());
        r.setRequesterUsername(user.username);
        r.setRequesterName(user.name);
        r.setDepartment(user.department);
        r.setSoftwareInput(software);
        r.setSource(source);
        r.setSourceUrl(sourceUrl);
        r.setRequestedVersion(version == null || version.isBlank() ? "latest" : version.trim());
        r.setJustification(justification);

        Assessment a = engine.assess(toInput(r), null);
        apply(r, a);
        r.setFinalDecision(a.decision());
        requests.save(r);

        log(r.getId(), user.username, "SUBMITTED", "software=" + r.getSoftwareInput() + ", source=" + source
                + ", version=" + r.getRequestedVersion());
        log(r.getId(), "engine", "ASSESSED", "decision=" + a.decision() + ", score=" + a.riskScore()
                + ", policy=" + a.policyVersion() + ", reason=" + a.summary());
        if (a.findings().stream().anyMatch(f -> "MANIPULATION_ATTEMPT".equals(f.getCode()))) {
            log(r.getId(), "engine", "SECURITY_ALERT", "Possible social-engineering / prompt-injection text in request");
        }
        if (a.decision() == Decision.APPROVED) mdmGrant(r, "engine");
        return r;
    }

    /** Human reviewer override. Must be a security reviewer, cannot review own request, must give a reason. */
    @Transactional
    public InstallRequest override(Long id, String reviewerUsername, Decision decision, String reason) {
        InstallRequest r = get(id);
        User reviewer = policy.findUser(reviewerUsername)
                .filter(User::isReviewer)
                .orElseThrow(() -> new IllegalArgumentException("Only users with the security-reviewer role can override"));
        if (reviewer.username.equalsIgnoreCase(r.getRequesterUsername())) {
            throw new IllegalArgumentException("Separation of duties: you cannot review your own request");
        }
        if (decision == null) throw new IllegalArgumentException("Decision is required");
        if (reason == null || reason.trim().length() < 10) {
            throw new IllegalArgumentException("A reason of at least 10 characters is required");
        }
        Decision old = r.getFinalDecision();
        r.setFinalDecision(decision);
        r.setOverriddenBy(reviewer.username);
        r.setOverrideReason(reason.trim());
        r.setOverriddenAt(Instant.now());
        requests.save(r);
        log(id, reviewer.username, "OVERRIDE", old + " -> " + decision + " (auto decision was " + r.getAutoDecision()
                + "). Reason: " + reason.trim());
        if (decision == Decision.APPROVED && old != Decision.APPROVED) mdmGrant(r, reviewer.username);
        if (decision != Decision.APPROVED && old == Decision.APPROVED) mdmRevoke(r, reviewer.username, "override");
        return r;
    }

    /**
     * Re-assess every currently approved request against fresh threat data.
     * Anything with a NEW blocking finding (not present at approval time) is pulled back to NEEDS_REVIEW.
     * A threat-data outage is NOT a new threat: the approval is kept and the check retries next run.
     */
    @Transactional
    public int recheckApproved(String actor) {
        if (intel instanceof HttpThreatIntel h) h.clearCache();
        int flagged = 0;
        for (InstallRequest r : requests.findByFinalDecision(Decision.APPROVED)) {
            Instant since = r.getOverriddenAt() != null ? r.getOverriddenAt() : r.getLastAssessedAt();
            Assessment a = engine.assess(toInput(r), since);
            Set<String> before = r.getFindings().stream()
                    .filter(f -> f.getEffect() != Effect.NONE).map(Finding::getCode).collect(Collectors.toSet());
            boolean intelDown = a.findings().stream().anyMatch(f -> f.getCode().startsWith("INTEL_UNAVAILABLE"));
            List<Finding> newBlocking = a.findings().stream()
                    .filter(f -> f.getEffect() != Effect.NONE && !before.contains(f.getCode()))
                    .filter(f -> !f.getCode().startsWith("INTEL_UNAVAILABLE"))
                    .toList();
            if (newBlocking.isEmpty() && intelDown) {
                log(r.getId(), actor, "RECHECK_INCOMPLETE", "Threat data unavailable; approval kept, will retry next run");
            } else if (newBlocking.isEmpty()) {
                r.setLastAssessedAt(Instant.now());
                log(r.getId(), actor, "RECHECK_OK", "Still approved; no new blocking findings");
            } else {
                apply(r, a);
                r.setFinalDecision(Decision.NEEDS_REVIEW);
                log(r.getId(), actor, "RECHECK_FLAGGED", "Pulled back to NEEDS_REVIEW: "
                        + newBlocking.stream().map(f -> f.getCode() + " - " + f.getMessage()).collect(Collectors.joining(" | ")));
                mdmRevoke(r, actor, "re-check found new risk");
                flagged++;
            }
            requests.save(r);
        }
        return flagged;
    }

    @Scheduled(cron = "${app.recheck.cron}")
    public void scheduledRecheck() {
        recheckApproved("scheduler");
    }

    public InstallRequest get(Long id) {
        return requests.findById(id).orElseThrow(() -> new IllegalArgumentException("Request not found"));
    }

    public List<InstallRequest> all() { return requests.findAllByOrderByIdDesc(); }

    public List<AuditEvent> auditFor(Long id) { return audit.findByRequestIdOrderByIdAsc(id); }

    public List<AuditEvent> auditAll() { return audit.findAllByOrderByIdDesc(); }

    public long count(Decision d) { return requests.countByFinalDecision(d); }

    public boolean isEmpty() { return requests.count() == 0; }

    // ---------------------------------------------------------------- helpers

    private RequestInput toInput(InstallRequest r) {
        return new RequestInput(r.getRequesterUsername(), r.getDepartment(), r.getSoftwareInput(), r.getSource(),
                r.getSourceUrl(), r.getRequestedVersion(), r.getJustification());
    }

    private void apply(InstallRequest r, Assessment a) {
        r.setMatchedSoftwareKey(a.matchedKey());
        r.setSoftwareName(a.softwareName());
        r.setRiskScore(a.riskScore());
        r.setAutoDecision(a.decision());
        r.setSummary(a.summary());
        r.setPolicyVersion(a.policyVersion());
        r.setFindings(a.findings());
        r.setLastAssessedAt(Instant.now());
    }

    /**
     * Simulated MDM hook. In production: call the Jamf Pro API to add this device to the static group
     * that scopes the Self Service install policy for this app (and remove it on revoke).
     */
    private void mdmGrant(InstallRequest r, String actor) {
        log(r.getId(), actor, "MDM_ENTITLEMENT_GRANTED (simulated)",
                "Would scope Self Service policy '" + r.getMatchedSoftwareKey() + "' to " + r.getRequesterUsername() + "'s device");
    }

    private void mdmRevoke(InstallRequest r, String actor, String why) {
        log(r.getId(), actor, "MDM_ENTITLEMENT_REVOKED (simulated)",
                "Would remove " + r.getRequesterUsername() + "'s device from '" + r.getMatchedSoftwareKey() + "' scope: " + why);
    }

    private void log(Long id, String actor, String action, String details) {
        audit.save(new AuditEvent(id, actor, action, details));
    }
}
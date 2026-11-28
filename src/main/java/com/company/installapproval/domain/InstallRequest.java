package com.company.installapproval.domain;

import com.company.installapproval.domain.Enums.Decision;
import com.company.installapproval.domain.Enums.Source;
import jakarta.persistence.*;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@Entity
public class InstallRequest {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private Instant createdAt;

    // Identity comes from the directory, never from what the requester typed.
    private String requesterUsername;
    private String requesterName;
    private String department;

    // Raw requester input (untrusted)
    private String softwareInput;
    @Enumerated(EnumType.STRING)
    private Source source;
    @Column(length = 300)
    private String sourceUrl;
    private String requestedVersion;
    @Column(length = 2000)
    private String justification;

    // Assessment result
    private String matchedSoftwareKey;
    private String softwareName;
    private int riskScore;
    @Enumerated(EnumType.STRING)
    private Decision autoDecision;
    @Enumerated(EnumType.STRING)
    private Decision finalDecision;
    @Column(length = 1000)
    private String summary;
    private String policyVersion;
    private Instant lastAssessedAt;

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "finding", joinColumns = @JoinColumn(name = "request_id"))
    @OrderColumn(name = "idx")
    private List<Finding> findings = new ArrayList<>();

    // Human override
    private String overriddenBy;
    @Column(length = 1000)
    private String overrideReason;
    private Instant overriddenAt;

    public boolean isOverridden() { return overriddenBy != null; }

    // --- getters / setters ---
    public Long getId() { return id; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public String getRequesterUsername() { return requesterUsername; }
    public void setRequesterUsername(String v) { this.requesterUsername = v; }
    public String getRequesterName() { return requesterName; }
    public void setRequesterName(String v) { this.requesterName = v; }
    public String getDepartment() { return department; }
    public void setDepartment(String v) { this.department = v; }
    public String getSoftwareInput() { return softwareInput; }
    public void setSoftwareInput(String v) { this.softwareInput = v; }
    public Source getSource() { return source; }
    public void setSource(Source v) { this.source = v; }
    public String getSourceUrl() { return sourceUrl; }
    public void setSourceUrl(String v) { this.sourceUrl = v; }
    public String getRequestedVersion() { return requestedVersion; }
    public void setRequestedVersion(String v) { this.requestedVersion = v; }
    public String getJustification() { return justification; }
    public void setJustification(String v) { this.justification = v; }
    public String getMatchedSoftwareKey() { return matchedSoftwareKey; }
    public void setMatchedSoftwareKey(String v) { this.matchedSoftwareKey = v; }
    public String getSoftwareName() { return softwareName; }
    public void setSoftwareName(String v) { this.softwareName = v; }
    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int v) { this.riskScore = v; }
    public Decision getAutoDecision() { return autoDecision; }
    public void setAutoDecision(Decision v) { this.autoDecision = v; }
    public Decision getFinalDecision() { return finalDecision; }
    public void setFinalDecision(Decision v) { this.finalDecision = v; }
    public String getSummary() { return summary; }
    public void setSummary(String v) { this.summary = v; }
    public String getPolicyVersion() { return policyVersion; }
    public void setPolicyVersion(String v) { this.policyVersion = v; }
    public Instant getLastAssessedAt() { return lastAssessedAt; }
    public void setLastAssessedAt(Instant v) { this.lastAssessedAt = v; }
    public List<Finding> getFindings() { return findings; }
    public void setFindings(List<Finding> f) { this.findings.clear(); this.findings.addAll(f); }
    public String getOverriddenBy() { return overriddenBy; }
    public void setOverriddenBy(String v) { this.overriddenBy = v; }
    public String getOverrideReason() { return overrideReason; }
    public void setOverrideReason(String v) { this.overrideReason = v; }
    public Instant getOverriddenAt() { return overriddenAt; }
    public void setOverriddenAt(Instant v) { this.overriddenAt = v; }
}

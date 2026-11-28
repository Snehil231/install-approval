package com.company.installapproval.domain;

import com.company.installapproval.domain.Enums.Effect;
import com.company.installapproval.domain.Enums.Severity;
import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;

/** One piece of evidence behind a decision. Every decision is the sum of its findings. */
@Embeddable
public class Finding {

    /** Stable machine code, e.g. POLICY_BANNED, SOURCE_UNOFFICIAL. Used by re-checks to spot NEW problems. */
    private String code;

    @Enumerated(EnumType.STRING)
    private Severity severity;

    @Enumerated(EnumType.STRING)
    private Effect effect;

    private int points;

    @Column(length = 1000)
    private String message;

    /** Where the fact came from: policy key, API URL, matched text... so a human can verify it. */
    @Column(length = 1000)
    private String evidence;

    protected Finding() {}

    public Finding(String code, Severity severity, Effect effect, int points, String message, String evidence) {
        this.code = code;
        this.severity = severity;
        this.effect = effect;
        this.points = points;
        this.message = truncate(message);
        this.evidence = truncate(evidence);
    }

    private static String truncate(String s) {
        if (s == null) return null;
        return s.length() > 1000 ? s.substring(0, 997) + "..." : s;
    }

    public String getCode() { return code; }
    public Severity getSeverity() { return severity; }
    public Effect getEffect() { return effect; }
    public int getPoints() { return points; }
    public String getMessage() { return message; }
    public String getEvidence() { return evidence; }
}

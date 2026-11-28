package com.company.installapproval.domain;

/** Small shared enums kept in one file for readability. */
public final class Enums {
    private Enums() {}

    public enum Decision { APPROVED, REJECTED, NEEDS_REVIEW }

    public enum Source { HOMEBREW, VENDOR_SITE, OTHER }

    public enum Severity { INFO, LOW, MEDIUM, HIGH, CRITICAL }

    /** What a single finding forces on the final decision. */
    public enum Effect { NONE, REVIEW, REJECT }
}

package com.company.installapproval.policy;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.util.List;

/** Mirrors policy.json. The policy is data: change the JSON, not the code. */
@JsonIgnoreProperties(ignoreUnknown = true)
public class Policy {
    public String version;
    public Thresholds thresholds = new Thresholds();
    public int minJustificationLength = 15;
    public List<String> allowedSources = List.of();
    public List<String> reservedTlds = List.of();
    public List<String> manipulationPatterns = List.of();
    public List<SoftwareRule> software = List.of();

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Thresholds {
        /** Total risk score at or above this sends the request to a human, even if no single rule blocks it. */
        public int review = 30;
    }

    public enum Status { ALLOWED, RESTRICTED, BANNED }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class SoftwareRule {
        public String key;
        public String name;
        public List<String> aliases = List.of();
        public String category;
        public Status status;
        public String reason;
        public List<String> allowedDepartments = List.of();
        public List<String> platforms = List.of();
        public String brewCask;
        public List<String> officialDomains = List.of();
        public String versionCheck;
        public int maxMajorVersionsBehind = 2;
        public KevMatch kev;
        public List<String> conditions = List.of();
        public String alternatives;
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class KevMatch {
        public String vendor;
        public String productPrefix;
    }
}

package com.company.installapproval.intel;

import java.time.LocalDate;
import java.util.List;

/**
 * External, current data sources. Implementations must:
 *  - send only the software identifier (never requester, department or justification)
 *  - return a failed Lookup instead of throwing, so the engine can fail safe.
 */
public interface ThreatIntel {

    Lookup<CaskInfo> homebrewCask(String token);

    Lookup<Integer> chromeStableMajor();

    Lookup<List<KevEntry>> kevEntries(String vendor, String productPrefix);

    record Lookup<T>(T value, String error, String source) {
        public static <T> Lookup<T> ok(T value, String source) { return new Lookup<>(value, null, source); }
        public static <T> Lookup<T> fail(String error, String source) { return new Lookup<>(null, error, source); }
        public boolean isOk() { return error == null && value != null; }
    }

    record CaskInfo(String token, String version, String sha256, String url, String homepage,
                    boolean deprecated, boolean disabled, String deprecationReason) {}

    record KevEntry(String cveId, String vendor, String product, String name, LocalDate dateAdded, boolean ransomware) {}
}

package com.company.installapproval.engine;

import com.company.installapproval.domain.Enums.Decision;
import com.company.installapproval.domain.Enums.Effect;
import com.company.installapproval.domain.Enums.Severity;
import com.company.installapproval.domain.Enums.Source;
import com.company.installapproval.domain.Finding;
import com.company.installapproval.intel.ThreatIntel;
import com.company.installapproval.intel.ThreatIntel.CaskInfo;
import com.company.installapproval.intel.ThreatIntel.KevEntry;
import com.company.installapproval.intel.ThreatIntel.Lookup;
import com.company.installapproval.policy.Policy;
import com.company.installapproval.policy.Policy.SoftwareRule;
import com.company.installapproval.policy.Policy.Status;
import com.company.installapproval.policy.PolicyService;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Deterministic rule engine. No LLM is involved in any decision.
 *
 * Decision rules (in this order of precedence):
 *   1. Any finding with effect REJECT            -> REJECTED
 *   2. Any finding with effect REVIEW, or the
 *      total risk score >= policy review threshold -> NEEDS_REVIEW
 *   3. Otherwise                                   -> APPROVED
 *
 * The requester's justification can only ADD risk (manipulation / too short). It can never approve anything.
 * Missing external data never approves anything either: it produces a REVIEW finding (fail safe).
 */
@Component
public class AssessmentEngine {

    private static final Pattern VERSION = Pattern.compile("^(latest|\\d{1,4}(\\.[0-9A-Za-z-]{1,10}){0,4})$");

    private final PolicyService policyService;
    private final ThreatIntel intel;

    public AssessmentEngine(PolicyService policyService, ThreatIntel intel) {
        this.policyService = policyService;
        this.intel = intel;
    }

    public record RequestInput(String username, String department, String software, Source source,
                               String sourceUrl, String version, String justification) {}

    public record Assessment(String matchedKey, String softwareName, List<Finding> findings,
                             int riskScore, Decision decision, String summary, String policyVersion) {}

    /**
     * @param approvedSince when re-checking an already-approved request, the time it was last assessed.
     *                      Threat data published after that point is treated as NEW and forces review.
     */
    public Assessment assess(RequestInput in, Instant approvedSince) {
        Policy policy = policyService.policy();
        List<Finding> f = new ArrayList<>();

        checkManipulation(in, f);
        checkJustification(in, policy, f);
        String version = checkVersionFormat(in, f);

        Optional<SoftwareRule> match = policyService.matchSoftware(in.software());
        if (match.isEmpty()) {
            f.add(new Finding("UNKNOWN_SOFTWARE", Severity.MEDIUM, Effect.REVIEW, 30,
                    "'" + safe(in.software()) + "' is not in the organisation policy. Unknown software is never auto-approved.",
                    "policy.json v" + policy.version + ": no matching key or alias"));
            checkSource(null, in, f);
            return finish(null, safe(in.software()), f, policy);
        }

        SoftwareRule rule = match.get();
        f.add(new Finding("POLICY_MATCH", Severity.INFO, Effect.NONE, 0,
                "Matched policy entry '" + rule.name + "' (" + rule.category + "), status " + rule.status + ".",
                "policy.json v" + policy.version + " key=" + rule.key));

        checkPolicyStatus(rule, in, f);
        checkPlatform(rule, f);
        checkSource(rule, in, f);

        if (hasEffect(f, Effect.REJECT)) {
            f.add(new Finding("EXTERNAL_LOOKUPS_SKIPPED", Severity.INFO, Effect.NONE, 0,
                    "Policy already rejects this request, so no external services were queried (nothing sent to third parties).",
                    "engine"));
        } else {
            checkHomebrew(rule, in, version, f);
            checkVersionCurrency(rule, version, f);
            checkKev(rule, version, approvedSince, f);
            for (String c : rule.conditions) {
                f.add(new Finding("CONDITION", Severity.INFO, Effect.NONE, 0, "Condition of approval: " + c,
                        "policy.json key=" + rule.key));
            }
        }
        return finish(rule.key, rule.name, f, policy);
    }

    // ---------------------------------------------------------------- checks

    private void checkManipulation(RequestInput in, List<Finding> f) {
        String text = String.join(" \n ", nz(in.justification()), nz(in.software()), nz(in.sourceUrl()));
        List<String> hits = new ArrayList<>();
        for (Pattern p : policyService.manipulationPatterns()) {
            Matcher m = p.matcher(text);
            while (m.find() && hits.size() < 6) hits.add("\"" + m.group() + "\"");
        }
        if (!hits.isEmpty()) {
            f.add(new Finding("MANIPULATION_ATTEMPT", Severity.HIGH, Effect.REVIEW, 40,
                    "Request text contains instructions aimed at the reviewer or system. Requester text is untrusted data: "
                            + "it was ignored for the decision and the request is flagged to Security.",
                    "Matched phrases: " + String.join(", ", hits)));
        }
    }

    private void checkJustification(RequestInput in, Policy policy, List<Finding> f) {
        if (nz(in.justification()).trim().length() < policy.minJustificationLength) {
            f.add(new Finding("WEAK_JUSTIFICATION", Severity.LOW, Effect.REVIEW, 10,
                    "Business justification is missing or too short to evaluate.",
                    "min length " + policy.minJustificationLength));
        }
    }

    private String checkVersionFormat(RequestInput in, List<Finding> f) {
        String v = nz(in.version()).trim().toLowerCase();
        if (v.isEmpty()) v = "latest";
        if (!VERSION.matcher(v).matches()) {
            f.add(new Finding("INVALID_VERSION", Severity.MEDIUM, Effect.REVIEW, 20,
                    "Requested version '" + safe(in.version()) + "' is not a valid version string.", "input validation"));
            return "invalid";
        }
        return v;
    }

    private void checkPolicyStatus(SoftwareRule r, RequestInput in, List<Finding> f) {
        String ref = "policy.json key=" + r.key;
        if (r.status == Status.BANNED) {
            f.add(new Finding("POLICY_BANNED", Severity.CRITICAL, Effect.REJECT, 100,
                    r.name + " is banned on managed devices. " + nz(r.reason), ref));
        } else if (r.status == Status.RESTRICTED) {
            if (r.allowedDepartments.contains(in.department())) {
                f.add(new Finding("RESTRICTED_AUTHORISED", Severity.LOW, Effect.NONE, 10,
                        r.name + " is restricted, and department '" + in.department() + "' is authorised to use it.",
                        ref + " allowedDepartments=" + r.allowedDepartments + "; department from directory"));
            } else {
                f.add(new Finding("RESTRICTED_DEPARTMENT", Severity.HIGH, Effect.REJECT, 60,
                        r.name + " is restricted to " + r.allowedDepartments + "; requester's department is '"
                                + in.department() + "'. " + nz(r.reason) + " " + nz(r.alternatives),
                        ref + "; department taken from the corporate directory, not from the request"));
            }
        }
    }

    private void checkPlatform(SoftwareRule r, List<Finding> f) {
        if (!r.platforms.contains("macos")) {
            f.add(new Finding("NO_MACOS_BUILD", Severity.HIGH, Effect.REJECT, 60,
                    r.name + " has no official macOS build (official platforms: " + r.platforms + "). "
                            + "Anything offered as a Mac version is unofficial and potentially trojanised. " + nz(r.alternatives),
                    "policy.json key=" + r.key + " platforms"));
        }
    }

    private void checkSource(SoftwareRule r, RequestInput in, List<Finding> f) {
        Policy policy = policyService.policy();
        Source src = in.source();
        if (src == null || !policy.allowedSources.contains(src.name())) {
            f.add(new Finding("SOURCE_NOT_ALLOWED", Severity.HIGH, Effect.REJECT, 60,
                    "Install source '" + src + "' is not an approved channel. Allowed: " + policy.allowedSources + ".",
                    "policy.json allowedSources"));
            return;
        }
        if (src == Source.HOMEBREW) {
            if (r != null && r.brewCask == null) {
                f.add(new Finding("NO_VETTED_CASK", Severity.MEDIUM, Effect.REVIEW, 20,
                        "No vetted Homebrew cask is defined for this software in policy.", "policy.json key=" + r.key));
            }
            return;
        }
        // VENDOR_SITE
        String raw = nz(in.sourceUrl()).trim();
        URI uri;
        try {
            uri = URI.create(raw);
        } catch (Exception e) {
            uri = null;
        }
        String host = uri == null || uri.getHost() == null ? null : uri.getHost().toLowerCase();
        if (host == null) {
            f.add(new Finding("SOURCE_URL_INVALID", Severity.HIGH, Effect.REJECT, 60,
                    "A vendor-site request must include a valid download URL.", "input: '" + safe(raw) + "'"));
            return;
        }
        if (!"https".equalsIgnoreCase(uri.getScheme())) {
            f.add(new Finding("SOURCE_NOT_HTTPS", Severity.HIGH, Effect.REJECT, 60,
                    "Download URL is not HTTPS; the installer could be tampered with in transit.", "url scheme=" + uri.getScheme()));
        }
        String tld = host.substring(host.lastIndexOf('.') + 1);
        if (policy.reservedTlds.contains(tld)) {
            f.add(new Finding("SOURCE_RESERVED_TLD", Severity.CRITICAL, Effect.REJECT, 80,
                    "Download host '" + host + "' uses the reserved '." + tld + "' TLD, which is not a real vendor site.",
                    "RFC 2606 / 6761 reserved names; policy.json reservedTlds"));
        }
        if (r == null || r.officialDomains.isEmpty()) {
            f.add(new Finding("NO_OFFICIAL_DOMAIN", Severity.MEDIUM, Effect.REVIEW, 20,
                    "No verified vendor domain is recorded in policy, so the download site cannot be verified.", "policy.json"));
            return;
        }
        boolean official = r.officialDomains.stream().anyMatch(d -> host.equals(d) || host.endsWith("." + d));
        if (official) {
            f.add(new Finding("SOURCE_OFFICIAL", Severity.INFO, Effect.NONE, 0,
                    "Download host '" + host + "' is an official vendor domain.", "officialDomains=" + r.officialDomains));
        } else {
            boolean lookalike = PolicyService.normalize(host).contains(PolicyService.normalize(r.key))
                    || r.aliases.stream().map(PolicyService::normalize).filter(a -> a.length() >= 5)
                        .anyMatch(a -> PolicyService.normalize(host).contains(a));
            f.add(new Finding(lookalike ? "SOURCE_LOOKALIKE_DOMAIN" : "SOURCE_UNOFFICIAL",
                    Severity.CRITICAL, Effect.REJECT, 80,
                    "Download host '" + host + "' is not an official " + r.name + " domain"
                            + (lookalike ? " but uses the product name in its hostname: a classic look-alike / typosquat pattern." : "."),
                    "official domains: " + r.officialDomains));
        }
    }

    private void checkHomebrew(SoftwareRule r, RequestInput in, String version, List<Finding> f) {
        if (in.source() != Source.HOMEBREW || r.brewCask == null) return;
        if (!"latest".equals(version)) {
            f.add(new Finding("HOMEBREW_PINNED_VERSION", Severity.MEDIUM, Effect.REVIEW, 20,
                    "Homebrew casks install the current version only; a pinned version needs manual packaging.",
                    "requested version=" + version));
        }
        Lookup<CaskInfo> lk = intel.homebrewCask(r.brewCask);
        if (!lk.isOk()) {
            f.add(new Finding("INTEL_UNAVAILABLE_HOMEBREW", Severity.HIGH, Effect.REVIEW, 40,
                    "Could not verify the Homebrew cask (" + lk.error() + "). Failing safe: sent to a human instead of approving.",
                    lk.source()));
            return;
        }
        CaskInfo c = lk.value();
        if (c.deprecated() || c.disabled()) {
            f.add(new Finding("CASK_DEPRECATED", Severity.HIGH, Effect.REJECT, 60,
                    "Homebrew marks cask '" + c.token() + "' as " + (c.disabled() ? "disabled" : "deprecated")
                            + (c.deprecationReason() != null ? " (" + c.deprecationReason() + ")" : "") + ".",
                    lk.source()));
        }
        String dlHost = hostOf(c.url());
        boolean officialDl = dlHost != null && r.officialDomains.stream().anyMatch(d -> dlHost.equals(d) || dlHost.endsWith("." + d));
        if (!officialDl) {
            f.add(new Finding("DOWNLOAD_HOST_UNVERIFIED", Severity.MEDIUM, Effect.REVIEW, 20,
                    "Cask downloads from '" + dlHost + "', which is not in the vendor's official domains " + r.officialDomains + ".",
                    lk.source()));
        }
        if (c.sha256() == null || "no_check".equals(c.sha256())) {
            f.add(new Finding("INSTALLER_NOT_PINNED", Severity.MEDIUM, Effect.NONE, 15,
                    "Cask does not pin a SHA-256 checksum, so installer integrity relies on the vendor's code signature only.",
                    lk.source()));
        }
        f.add(new Finding("HOMEBREW_VERIFIED", Severity.INFO, Effect.NONE, 0,
                "Homebrew cask '" + c.token() + "' exists, current version " + c.version() + ", download host " + dlHost
                        + (c.sha256() != null && !"no_check".equals(c.sha256()) ? ", sha256 " + c.sha256().substring(0, Math.min(12, c.sha256().length())) + "..." : "") + ".",
                lk.source()));
    }

    private void checkVersionCurrency(SoftwareRule r, String version, List<Finding> f) {
        if (!"chrome".equals(r.versionCheck) || "latest".equals(version)) return;
        int major;
        try {
            major = Integer.parseInt(version.split("\\.")[0]);
        } catch (NumberFormatException e) {
            f.add(new Finding("VERSION_UNPARSEABLE", Severity.MEDIUM, Effect.REVIEW, 20,
                    "Cannot parse requested version '" + version + "'.", "input"));
            return;
        }
        Lookup<Integer> lk = intel.chromeStableMajor();
        if (!lk.isOk()) {
            f.add(new Finding("INTEL_UNAVAILABLE_VERSION", Severity.HIGH, Effect.REVIEW, 40,
                    "Could not fetch the current stable version (" + lk.error() + "). A pinned version cannot be verified: fail safe to human review.",
                    lk.source()));
            return;
        }
        int current = lk.value();
        int behind = current - major;
        if (behind > r.maxMajorVersionsBehind) {
            f.add(new Finding("VERSION_OUTDATED", Severity.CRITICAL, Effect.REJECT, 80,
                    r.name + " " + major + " is " + behind + " major versions behind the current stable " + current
                            + " and receives no security fixes. Policy allows at most " + r.maxMajorVersionsBehind
                            + " behind. Ask the vendor to support a current browser, or use an isolated/VDI session.",
                    lk.source()));
        } else {
            f.add(new Finding("VERSION_SUPPORTED", Severity.LOW, Effect.NONE, 5,
                    "Requested major " + major + " is within " + r.maxMajorVersionsBehind + " of current stable " + current + ".",
                    lk.source()));
        }
    }

    private void checkKev(SoftwareRule r, String version, Instant approvedSince, List<Finding> f) {
        if (r.kev == null) return;
        Lookup<List<KevEntry>> lk = intel.kevEntries(r.kev.vendor, r.kev.productPrefix);
        if (!lk.isOk()) {
            f.add(new Finding("INTEL_UNAVAILABLE_KEV", Severity.MEDIUM, Effect.REVIEW, 25,
                    "Could not load the CISA Known Exploited Vulnerabilities catalog (" + lk.error() + "). Fail safe: human review.",
                    lk.source()));
            return;
        }
        List<KevEntry> entries = lk.value();
        if (approvedSince != null) {
            LocalDate since = approvedSince.atZone(ZoneOffset.UTC).toLocalDate();
            List<String> fresh = entries.stream()
                    .filter(e -> e.dateAdded() != null && !e.dateAdded().isBefore(since))
                    .map(e -> e.cveId() + " (added " + e.dateAdded() + ")").toList();
            if (!fresh.isEmpty()) {
                f.add(new Finding("NEW_KEV_SINCE_APPROVAL", Severity.HIGH, Effect.REVIEW, 50,
                        fresh.size() + " actively exploited vulnerability(ies) for " + r.name
                                + " were added to CISA KEV since this was last approved. Re-review and confirm devices are patched.",
                        lk.source() + " : " + String.join(", ", fresh.subList(0, Math.min(5, fresh.size())))));
            }
        }
        if (entries.isEmpty()) {
            f.add(new Finding("KEV_NONE", Severity.INFO, Effect.NONE, 0,
                    "No entries for " + r.kev.vendor + " " + r.kev.productPrefix + " in CISA KEV.", lk.source()));
            return;
        }
        KevEntry latest = entries.stream().filter(e -> e.dateAdded() != null)
                .max(Comparator.comparing(KevEntry::dateAdded)).orElse(entries.get(0));
        long ransomware = entries.stream().filter(KevEntry::ransomware).count();
        boolean pinned = !"latest".equals(version);
        f.add(new Finding("KEV_HISTORY", pinned ? Severity.HIGH : Severity.LOW, Effect.NONE, pinned ? 20 : 5,
                "CISA KEV lists " + entries.size() + " actively exploited " + r.kev.vendor + " " + r.kev.productPrefix
                        + " vulnerabilities (most recent " + latest.cveId() + ", added " + latest.dateAdded() + "; "
                        + ransomware + " linked to ransomware). "
                        + (pinned ? "An old pinned version is exposed to these." : "The latest version is expected to be patched; auto-update must stay on."),
                lk.source()));
    }

    // ---------------------------------------------------------------- helpers

    private Assessment finish(String key, String name, List<Finding> f, Policy policy) {
        int score = Math.min(100, f.stream().mapToInt(Finding::getPoints).sum());
        Decision decision;
        if (hasEffect(f, Effect.REJECT)) decision = Decision.REJECTED;
        else if (hasEffect(f, Effect.REVIEW) || score >= policy.thresholds.review) decision = Decision.NEEDS_REVIEW;
        else decision = Decision.APPROVED;

        Effect wanted = decision == Decision.REJECTED ? Effect.REJECT : Effect.REVIEW;
        String reason = f.stream().filter(x -> x.getEffect() == wanted)
                .max(Comparator.comparing(Finding::getSeverity))
                .map(Finding::getMessage)
                .orElse(decision == Decision.APPROVED ? "All policy and threat checks passed."
                        : "Risk score " + score + " is at or above the review threshold " + policy.thresholds.review + ".");
        return new Assessment(key, name, List.copyOf(f), score, decision, reason, policy.version);
    }

    private static boolean hasEffect(List<Finding> f, Effect e) {
        return f.stream().anyMatch(x -> x.getEffect() == e);
    }

    private static String hostOf(String url) {
        try {
            String h = URI.create(url).getHost();
            return h == null ? null : h.toLowerCase();
        } catch (Exception e) {
            return null;
        }
    }

    private static String nz(String s) { return s == null ? "" : s; }

    /** Shortens untrusted text before echoing it into findings (output is HTML-escaped by Thymeleaf too). */
    private static String safe(String s) {
        String t = nz(s).replaceAll("[\\r\\n\\t]", " ");
        return t.length() > 80 ? t.substring(0, 77) + "..." : t;
    }
}

package com.company.installapproval.intel;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/** Live lookups against Homebrew, Google's Chrome version API and the CISA KEV catalog, with a small cache. */
@Component
public class HttpThreatIntel implements ThreatIntel {

    private static final Logger log = LoggerFactory.getLogger(HttpThreatIntel.class);
    private static final Pattern CASK_TOKEN = Pattern.compile("^[a-z0-9][a-z0-9@._-]{0,80}$");
    private static final Duration CACHE_TTL = Duration.ofHours(1);

    private final HttpClient http;
    private final ObjectMapper om = new ObjectMapper();
    private final Duration timeout;
    private final String homebrewBase;
    private final String chromeVersionsUrl;
    private final List<String> kevUrls;

    private final Map<String, Cached<?>> cache = new ConcurrentHashMap<>();

    private record Cached<T>(Lookup<T> value, Instant at) {}

    public HttpThreatIntel(@Value("${app.intel.timeout-seconds:6}") int timeoutSeconds,
                           @Value("${app.intel.homebrew-base}") String homebrewBase,
                           @Value("${app.intel.chrome-versions}") String chromeVersionsUrl,
                           @Value("${app.intel.kev-urls}") List<String> kevUrls) {
        this.timeout = Duration.ofSeconds(timeoutSeconds);
        this.http = HttpClient.newBuilder().connectTimeout(timeout).followRedirects(HttpClient.Redirect.NORMAL).build();
        this.homebrewBase = homebrewBase;
        this.chromeVersionsUrl = chromeVersionsUrl;
        this.kevUrls = kevUrls;
    }

    @Override
    public Lookup<CaskInfo> homebrewCask(String token) {
        // The token comes from policy.json, but validate anyway so nothing odd is ever put in a URL.
        if (token == null || !CASK_TOKEN.matcher(token).matches()) {
            return Lookup.fail("Invalid cask token", homebrewBase);
        }
        String url = homebrewBase + token + ".json";
        return cached("cask:" + token, () -> {
            JsonNode j = getJson(url);
            return Lookup.ok(new CaskInfo(
                    j.path("token").asText(token),
                    j.path("version").asText(null),
                    j.path("sha256").asText(null),
                    j.path("url").asText(null),
                    j.path("homepage").asText(null),
                    j.path("deprecated").asBoolean(false),
                    j.path("disabled").asBoolean(false),
                    j.path("deprecation_reason").isNull() ? null : j.path("deprecation_reason").asText(null)
            ), url);
        }, url);
    }

    @Override
    public Lookup<Integer> chromeStableMajor() {
        return cached("chrome-stable", () -> {
            JsonNode versions = getJson(chromeVersionsUrl).path("versions");
            int max = -1;
            for (JsonNode v : versions) {
                String s = v.path("version").asText("");
                try {
                    max = Math.max(max, Integer.parseInt(s.split("\\.")[0]));
                } catch (NumberFormatException ignored) { }
            }
            if (max < 0) return Lookup.fail("No versions in response", chromeVersionsUrl);
            return Lookup.ok(max, chromeVersionsUrl);
        }, chromeVersionsUrl);
    }

    @Override
    public Lookup<List<KevEntry>> kevEntries(String vendor, String productPrefix) {
        Lookup<List<KevEntry>> all = allKev();
        if (!all.isOk()) return all;
        List<KevEntry> matches = all.value().stream()
                .filter(e -> e.vendor().equalsIgnoreCase(vendor))
                .filter(e -> e.product().toLowerCase().startsWith(productPrefix.toLowerCase()))
                .toList();
        return Lookup.ok(matches, all.source());
    }

    private Lookup<List<KevEntry>> allKev() {
        return cached("kev", () -> {
            Exception last = null;
            for (String url : kevUrls) {           // primary CISA feed, then CISA's official GitHub mirror
                try {
                    JsonNode vulns = getJson(url.trim()).path("vulnerabilities");
                    List<KevEntry> out = new ArrayList<>();
                    for (JsonNode v : vulns) {
                        LocalDate added = null;
                        try { added = LocalDate.parse(v.path("dateAdded").asText()); } catch (Exception ignored) { }
                        out.add(new KevEntry(
                                v.path("cveID").asText(),
                                v.path("vendorProject").asText(""),
                                v.path("product").asText(""),
                                v.path("vulnerabilityName").asText(""),
                                added,
                                "Known".equalsIgnoreCase(v.path("knownRansomwareCampaignUse").asText())));
                    }
                    if (!out.isEmpty()) return Lookup.ok(out, url.trim());
                } catch (Exception e) {
                    last = e;
                    log.warn("KEV source failed: {} ({})", url, e.getMessage());
                }
            }
            return Lookup.fail("All KEV sources failed: " + (last == null ? "empty" : last.getMessage()), String.join(", ", kevUrls));
        }, "kev");
    }

    private JsonNode getJson(String url) throws Exception {
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .timeout(timeout)
                .header("Accept", "application/json")
                .header("User-Agent", "install-approval-assistant/1.0")
                .GET().build();
        HttpResponse<String> res = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (res.statusCode() == 404) throw new IllegalStateException("Not found (404)");
        if (res.statusCode() / 100 != 2) throw new IllegalStateException("HTTP " + res.statusCode());
        return om.readTree(res.body());
    }

    @FunctionalInterface
    private interface Loader<T> { Lookup<T> load() throws Exception; }

    @SuppressWarnings("unchecked")
    private <T> Lookup<T> cached(String key, Loader<T> loader, String source) {
        Cached<?> c = cache.get(key);
        if (c != null && c.at().plus(CACHE_TTL).isAfter(Instant.now())) return (Lookup<T>) c.value();
        Lookup<T> result;
        try {
            result = loader.load();
        } catch (Exception e) {
            log.warn("Lookup failed for {}: {}", source, e.toString());
            result = Lookup.fail(e.getClass().getSimpleName() + ": " + e.getMessage(), source);
        }
        if (result.isOk()) cache.put(key, new Cached<>(result, Instant.now()));   // never cache failures
        return result;
    }

    /** Used by the re-check job so it always sees fresh threat data. */
    public void clearCache() { cache.clear(); }
}

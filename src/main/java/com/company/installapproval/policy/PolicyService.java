package com.company.installapproval.policy;

import com.company.installapproval.policy.Policy.SoftwareRule;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/** Loads policy.json and directory.json from the classpath. Fails at startup if either is broken (fail safe). */
@Service
public class PolicyService {

    private final Policy policy;
    private final List<User> users;
    private final List<Pattern> manipulationPatterns;

    public PolicyService() {
        ObjectMapper om = new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
        this.policy = read(om, "/policy.json", Policy.class);
        this.users = read(om, "/directory.json", Directory.class).users;
        this.manipulationPatterns = policy.manipulationPatterns.stream()
                .map(p -> Pattern.compile(p, Pattern.CASE_INSENSITIVE))
                .toList();
        validate();
    }

    private static <T> T read(ObjectMapper om, String path, Class<T> type) {
        try (InputStream in = PolicyService.class.getResourceAsStream(path)) {
            if (in == null) throw new IllegalStateException("Missing " + path);
            return om.readValue(in, type);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot parse " + path + ": " + e.getMessage(), e);
        }
    }

    private void validate() {
        for (SoftwareRule r : policy.software) {
            if (r.key == null || r.status == null || r.name == null) {
                throw new IllegalStateException("Invalid policy entry (key/name/status required): " + r.key);
            }
        }
    }

    public Policy policy() { return policy; }
    public List<User> users() { return users; }
    public List<Pattern> manipulationPatterns() { return manipulationPatterns; }

    public Optional<User> findUser(String username) {
        if (username == null) return Optional.empty();
        return users.stream().filter(u -> u.username.equalsIgnoreCase(username.trim())).findFirst();
    }

    public List<User> reviewers() {
        return users.stream().filter(User::isReviewer).toList();
    }

    /** Exact alias match after normalisation. No fuzzy matching: a near-miss name goes to a human. */
    public Optional<SoftwareRule> matchSoftware(String input) {
        String n = normalize(input);
        if (n.isEmpty()) return Optional.empty();
        return policy.software.stream()
                .filter(r -> r.aliases.stream().anyMatch(a -> normalize(a).equals(n)) || normalize(r.name).equals(n))
                .findFirst();
    }

    public static String normalize(String s) {
        if (s == null) return "";
        return s.toLowerCase().replace("+", "plus").replaceAll("[^a-z0-9]", "");
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Directory {
        public List<User> users = List.of();
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class User {
        public String username;
        public String name;
        public String department;
        public List<String> roles = List.of();

        public boolean isReviewer() { return roles.contains("security-reviewer"); }
        public String getUsername() { return username; }
        public String getName() { return name; }
        public String getDepartment() { return department; }
    }
}

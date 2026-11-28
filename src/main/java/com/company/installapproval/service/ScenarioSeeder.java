package com.company.installapproval.service;

import com.company.installapproval.domain.Enums.Source;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.stereotype.Component;

import java.io.InputStream;

/** Loads the 9 assessment scenarios on first start so the dashboard is populated. */
@Component
public class ScenarioSeeder implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(ScenarioSeeder.class);

    private final RequestService service;
    private final boolean enabled;

    public ScenarioSeeder(RequestService service, @Value("${app.seed-scenarios:true}") boolean enabled) {
        this.service = service;
        this.enabled = enabled;
    }

    @Override
    public void run(String... args) throws Exception {
        if (!enabled || !service.isEmpty()) return;
        try (InputStream in = getClass().getResourceAsStream("/scenarios.json")) {
            for (JsonNode s : new ObjectMapper().readTree(in)) {
                var r = service.submit(s.path("requester").asText(), s.path("software").asText(),
                        Source.valueOf(s.path("source").asText()), s.path("sourceUrl").asText(),
                        s.path("version").asText(), s.path("justification").asText());
                log.info("Scenario {} -> {} {} (score {})", s.path("scenario").asInt(), r.getSoftwareName(),
                        r.getFinalDecision(), r.getRiskScore());
            }
        }
    }
}

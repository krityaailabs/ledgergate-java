package labs.ledgergate.web;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

/** The production rules themselves are the Section 10 lab: LabWorksheetTest, s10 tests. */
class ProductionSettingsTest {

    @Test
    void developmentNeverComplains() {
        assertTrue(ProductionSettings.problems("development", "", "http://localhost", "http://localhost").isEmpty());
        assertTrue(ProductionSettings.problems(null, "", "http://localhost", "http://localhost").isEmpty());
    }

    @Test
    void aProductionProblemStopsTheStartAndIsPrinted() {
        // 10.2: the bean throws while the context starts, before the web server listens.
        IllegalStateException stop = assertThrows(IllegalStateException.class,
                () -> new ProductionSettings(List.of("LEDGERGATE_AUTH_ISSUER must start with https://")));
        assertTrue(stop.getMessage().contains("LedgerGate will not start in production"));
        assertTrue(stop.getMessage().contains("LEDGERGATE_AUTH_ISSUER must start with https://"));
    }

    private static final String SECRET = "x".repeat(32);   // a made-up value of the length production wants

    // Capstone F-3 (lecture 3.6): a confirmation must expire quickly, in every environment the repo describes.
    @Test
    void noComposeFileMakesAConfirmationLastLongerThanFiveMinutes() throws Exception {
        try (var files = java.nio.file.Files.list(java.nio.file.Path.of("."))) {
            for (java.nio.file.Path path : files.filter(p -> p.getFileName().toString().matches("compose.*\\.yaml"))
                    .sorted().toList()) {
                for (String line : java.nio.file.Files.readAllLines(path)) {
                    if (line.contains("LEDGERGATE_REQUEST_STATE_TTL_SECONDS:")) {
                        String value = line.split(":", 2)[1].trim().replace("\"", "");
                        assertTrue(Double.parseDouble(value) <= ProductionSettings.MAX_REQUEST_STATE_TTL_SECONDS,
                                path.getFileName() + ": " + line);
                    }
                }
            }
        }
    }

    @Test
    void productionRefusesALongConfirmationWindow() {
        assertEquals(List.of("LEDGERGATE_REQUEST_STATE_TTL_SECONDS must be at most 300 seconds"),
                ProductionSettings.problems("production", SECRET, "https://issuer.example/realms/ledgergate",
                        "https://ledgergate.example/mcp", "86400"));
    }

    // Capstone F-4 (lectures 8.7 and 10.2): plain-HTTP fetches are for the lab's sites, never for production.
    @Test
    void productionRefusesPlainHttpFetches() {
        assertEquals(List.of("LEDGERGATE_ALLOW_HTTP_FETCH must not be true in production"),
                ProductionSettings.problems("production", SECRET, "https://issuer.example/realms/ledgergate",
                        "https://ledgergate.example/mcp", "true", "120"));
    }

    @Test
    void theProductionOverlayTakesBackTheLabsPlainHttpSetting() throws Exception {
        String overlay = java.nio.file.Files.readString(java.nio.file.Path.of("compose.prod.yaml"));
        assertTrue(overlay.contains("LEDGERGATE_ALLOW_HTTP_FETCH: !reset null"));
    }

    // Final pass (S10-#18): the boundary of the request-state secret's length (32 characters).
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"31,true", "32,false"})
    void theSecretMustHaveAtLeast32Characters(int length, boolean refused) {
        var problems = ProductionSettings.problems("production", "x".repeat(length),
                "https://issuer.example/realms/ledgergate", "https://ledgergate.example/mcp");
        assertEquals(refused, problems.stream().anyMatch(p -> p.contains("LEDGERGATE_REQUEST_STATE_SECRET")));
    }
}

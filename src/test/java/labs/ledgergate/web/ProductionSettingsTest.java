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
}

package labs.ledgergate.web;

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
}

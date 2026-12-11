package labs.ledgergate.web;

import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** The production rules themselves are the Section 10 lab: LabWorksheetTest, s10 tests. */
class ProductionSettingsTest {

    @Test
    void developmentNeverComplains() {
        assertTrue(ProductionSettings.problems("development", "", "http://localhost", "http://localhost").isEmpty());
        assertTrue(ProductionSettings.problems(null, "", "http://localhost", "http://localhost").isEmpty());
    }
}

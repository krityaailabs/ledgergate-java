package labs.ledgergate;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import labs.ledgergate.bank.BranchDirectory;
import labs.ledgergate.web.HealthController;

/** In-process smoke tests for the preview server. */
@SpringBootTest
class LedgerGateApplicationTest {

    @Autowired
    private HealthController health;

    @Autowired
    private BranchDirectory directory;

    @Test
    void healthRoute() {
        assertEquals(Map.of("status", "ok", "server", "ledgergate", "version", "0.1.0"), health.healthz());
    }

    @Test
    void branchDataIsKeyedByItsOwnCode() {
        assertEquals("LG-003", directory.find("LG-003").branchCode());
    }
}

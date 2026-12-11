package labs.ledgergate.web;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;

/** What the gateway's configuration file promises. */
class GatewayFilesTest {

    // Capstone F-5 (lecture 11.3): the gateway's limits are enforced unless an operator switches them off at run time.
    @Test
    void theGatewayStartsWithItsLimitsEnforced() throws Exception {
        String envoy = Files.readString(Path.of("gateway", "envoy.yaml"));
        String defaults = envoy.substring(envoy.indexOf("- name: defaults"), envoy.indexOf("- name: admin"));
        assertFalse(defaults.contains("gateway.limits.enforced"), defaults);
        assertTrue(envoy.contains("default_value: { numerator: 100, denominator: HUNDRED }"));
    }
}

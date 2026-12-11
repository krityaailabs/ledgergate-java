package labs.ledgergate.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.http.HttpResponse;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;

/** Release 1.0: get_statement gives one account's month, oldest first, with the totals. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class StatementsTest {

    @LocalServerPort
    private int port;

    @DynamicPropertySource
    static void keys(DynamicPropertyRegistry registry) {
        registry.add("ledgergate.auth.issuer", () -> TestTokens.ISSUER);
        registry.add("ledgergate.auth.resource", () -> TestTokens.RESOURCE);
        registry.add("ledgergate.auth.jwks-url", TestTokens::publishKeys);
    }

    private HttpResponse<String> statement(String account, String month) {
        return McpCalls.call(port, "get_statement", "{\"account_id\":\"" + account + "\",\"month\":\"" + month + "\"}",
                McpCalls.claims("ledgergate accounts:read"));
    }

    @Test
    void aStatementListsTheMonthsTransactionsOldestFirstWithTheTotals() {
        HttpResponse<String> reply = statement("A-2006", "2026-11");
        assertEquals(200, reply.statusCode(), reply.body());
        assertNull(McpCalls.toolError(reply), reply.body());
        JsonNode result = McpCalls.JSON.readTree(reply.body()).path("result").path("structuredContent");
        String text = result.toString();
        assertTrue(text.indexOf("T-10040") >= 0 && text.indexOf("T-10040") < text.indexOf("T-10043"), text);
        assertEquals("0.00", result.path("money_in").asString());
        assertEquals("101.84", result.path("money_out").asString());
    }

    @Test
    void aMonthInAnotherFormIsRefusedWithTheFormToUse() {
        assertEquals("month must look like 2026-11 (year, then month).",
                McpCalls.toolError(statement("A-2006", "Nov 2026")));
    }

    @Test
    void anotherCustomersStatementIsAnUnknownAccount() {
        // Dara (C-1004, the default token) asks for Ada's account A-2001: the answer an unknown account gets.
        assertEquals("Unknown account 'A-2001'. Call list_accounts with the customer id to see their accounts.",
                McpCalls.toolError(statement("A-2001", "2026-11")));
    }
}

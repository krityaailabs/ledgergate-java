package labs.ledgergate.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;

/**
 * Machine-to-machine access (7.5): a token from the client credentials grant has no user. LedgerGate treats it like
 * any other token: the customer comes from its customer_id claim, the tool from its scope.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ClientCredentialsTest {

    private static final String SYNC_SUB = "0d000000-0000-4000-8000-0000000071c1";   // a service-account user
    private static final String UNKNOWN_A2001 =
            "Unknown account 'A-2001'. Call list_accounts with the customer id to see their accounts.";

    @LocalServerPort
    private int port;

    @DynamicPropertySource
    static void keys(DynamicPropertyRegistry registry) {
        registry.add("ledgergate.auth.issuer", () -> TestTokens.ISSUER);
        registry.add("ledgergate.auth.resource", () -> TestTokens.RESOURCE);
        registry.add("ledgergate.auth.jwks-url", TestTokens::publishKeys);
    }

    /** What Keycloak puts in a service account's token: no user name, the client as azp, the customer from a mapper. */
    private static Map<String, Object> serviceAccount(String customer) {
        Map<String, Object> claims = new java.util.HashMap<>();
        claims.put("sub", SYNC_SUB);
        claims.put("azp", "tidewater-ledger-sync");
        claims.put("scope", "ledgergate accounts:read");
        claims.put("customer_id", customer);
        return claims;
    }

    private HttpResponse<String> discover() throws Exception {
        String body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\",\"params\":{\"_meta\":{"
                + "\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\","
                + "\"io.modelcontextprotocol/clientInfo\":{\"name\":\"test\",\"version\":\"1.0.0\"},"
                + "\"io.modelcontextprotocol/clientCapabilities\":{}}}}";
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/mcp"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2026-07-28").header("Mcp-Method", "server/discover")
                .header("Authorization", "Bearer " + TestTokens.mint(serviceAccount("C-2001")))
                .POST(HttpRequest.BodyPublishers.ofString(body)).build();
        return HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void discoverListsTheClientCredentialsExtension() throws Exception {
        HttpResponse<String> reply = discover();
        assertEquals(200, reply.statusCode(), reply.body());
        JsonNode capabilities = McpCalls.JSON.readTree(reply.body()).path("result").path("capabilities");
        assertTrue(capabilities.path("extensions").has("io.modelcontextprotocol/oauth-client-credentials"),
                reply.body());
        assertTrue(capabilities.has("tools"), "the rest of the answer is unchanged: " + reply.body());
    }

    @Test
    void aServiceAccountReadsOnlyItsCustomersTransactions() {
        HttpResponse<String> own = McpCalls.call(port, "list_transactions", "{\"account_id\":\"A-2101\"}",
                serviceAccount("C-2001"));
        assertEquals(200, own.statusCode(), own.body());
        assertNull(McpCalls.toolError(own), own.body());
        JsonNode transactions = McpCalls.JSON.readTree(own.body()).path("result").path("structuredContent")
                .path("transactions");
        assertEquals(3, transactions.size(), own.body());

        HttpResponse<String> other = McpCalls.call(port, "list_transactions", "{\"account_id\":\"A-2001\"}",
                serviceAccount("C-2001"));
        assertEquals(UNKNOWN_A2001, McpCalls.toolError(other));
    }

    @Test
    void aServiceAccountWithoutACustomerIsNotLinkedToOne() {
        Map<String, Object> claims = serviceAccount(null);
        HttpResponse<String> reply = McpCalls.call(port, "list_accounts", "{\"customer_id\":\"C-2001\"}", claims);
        assertEquals("This sign-in is not linked to a bank customer.", McpCalls.toolError(reply));
    }

    @Test
    void aServiceAccountCannotPay() {
        String payment = "{\"customer_id\":\"C-2001\",\"from_account_id\":\"A-2101\",\"to_account_id\":\"A-2102\","
                + "\"amount\":\"25.00\",\"reference\":\"test\",\"idempotency_key\":\"cc-test-1\"}";
        HttpResponse<String> reply = McpCalls.call(port, "make_payment", payment, serviceAccount("C-2001"));
        assertEquals(403, reply.statusCode());
        String challenge = reply.headers().firstValue("WWW-Authenticate").orElseThrow();
        assertTrue(challenge.contains("error=\"insufficient_scope\""), challenge);
        assertTrue(challenge.contains("scope=\"ledgergate payments:write\""), challenge);
    }
}

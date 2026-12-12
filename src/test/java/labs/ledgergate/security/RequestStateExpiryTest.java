package labs.ledgergate.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;

/**
 * Final pass (S03-B1): a confirmation's state expires. With a one-second window, an answer sent at once is accepted
 * and the same kind of answer sent after the window is refused. The Python track has the same test.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class RequestStateExpiryTest {

    @LocalServerPort
    private int port;

    @DynamicPropertySource
    static void keys(DynamicPropertyRegistry registry) {
        registry.add("ledgergate.auth.issuer", () -> TestTokens.ISSUER);
        registry.add("ledgergate.auth.resource", () -> TestTokens.RESOURCE);
        registry.add("ledgergate.auth.jwks-url", TestTokens::publishKeys);
        registry.add("LEDGERGATE_REQUEST_STATE_TTL_SECONDS", () -> "1");
    }

    private static final Map<String, Object> PAYER = Map.of("scope", "ledgergate accounts:read payments:write");
    private static final String ACCEPT = ",\"inputResponses\":{\"confirm\":{\"action\":\"accept\","
            + "\"content\":{\"confirm\":true}}},\"requestState\":";

    private static String arguments(String key) {
        return "{\"customer_id\":\"C-1004\",\"from_account_id\":\"A-2006\",\"to_account_id\":\"A-2007\","
                + "\"amount\":\"1.00\",\"reference\":\"Expiry test\",\"idempotency_key\":\"" + key + "\"}";
    }

    private JsonNode pay(String key, String extra) {
        return McpCalls.JSON.readTree(McpCalls.call(port, "make_payment", arguments(key), extra, PAYER,
                "make_payment").body());
    }

    private JsonNode answerAfter(String key, long millis) throws InterruptedException {
        String state = pay(key, "").path("result").path("requestState").asString();
        Thread.sleep(millis);
        return pay(key, ACCEPT + McpCalls.JSON.writeValueAsString(state));
    }

    @Test
    void anAnswerInTimeIsAccepted() throws Exception {
        JsonNode reply = answerAfter("expiry-test-0001", 0);
        assertEquals("completed", reply.path("result").path("structuredContent").path("status").asString(),
                reply.toString());
    }

    @Test
    void anAnswerAfterTheWindowIsRefused() throws Exception {
        JsonNode reply = answerAfter("expiry-test-0002", 2500);
        assertTrue(reply.has("error"), reply.toString());
        assertEquals(-32602, reply.path("error").path("code").asInt());
        assertEquals("Invalid or expired requestState", reply.path("error").path("message").asString());
    }
}

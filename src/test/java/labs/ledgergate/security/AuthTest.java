package labs.ledgergate.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Supplier;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Sign-in: /mcp serves a request only with a valid access token; the health route stays open.
 * The tokens are made in TestTokens with a key the server reads from a test key set, so no Keycloak runs.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AuthTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final HttpClient CLIENT = HttpClient.newHttpClient();
    private static final String META = "\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\","
            + "\"io.modelcontextprotocol/clientInfo\":{\"name\":\"auth-test\",\"version\":\"1.0.0\"},"
            + "\"io.modelcontextprotocol/clientCapabilities\":{\"elicitation\":{\"form\":{}}}}";
    private static final String TOOLS_LIST = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{"
            + META + "}}";

    @LocalServerPort
    private int port;

    @DynamicPropertySource
    static void keys(DynamicPropertyRegistry registry) {
        registry.add("ledgergate.auth.issuer", () -> TestTokens.ISSUER);
        registry.add("ledgergate.auth.resource", () -> TestTokens.RESOURCE);
        registry.add("ledgergate.auth.jwks-url", TestTokens::publishKeys);
    }

    private HttpResponse<String> post(String body, String method, String name, String token) {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/mcp"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2026-07-28")
                .header("Mcp-Method", method)
                .POST(HttpRequest.BodyPublishers.ofString(body));
        if (name != null) {
            request.header("Mcp-Name", name);
        }
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        try {
            return CLIENT.send(request.build(), HttpResponse.BodyHandlers.ofString());
        }
        catch (IOException | InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }

    private HttpResponse<String> toolsList(String token) {
        return post(TOOLS_LIST, "tools/list", null, token);
    }

    @Test
    void healthNeedsNoToken() throws Exception {
        HttpResponse<String> reply = CLIENT.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port
                + "/healthz")).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(200, reply.statusCode());
    }

    @Test
    void aValidTokenIsAccepted() {
        HttpResponse<String> reply = toolsList(TestTokens.mint(Map.of()));
        assertEquals(200, reply.statusCode(), reply.body());
        assertTrue(reply.body().contains("\"make_payment\""));
    }

    @Test
    void noTokenIsRefused() {
        HttpResponse<String> reply = toolsList(null);
        assertEquals(401, reply.statusCode());
        assertTrue(reply.headers().firstValue("WWW-Authenticate").orElse("").startsWith("Bearer "));
    }

    private static Map<String, Object> claim(String name, Object value) {
        Map<String, Object> changes = new HashMap<>();
        changes.put(name, value);
        return changes;
    }

    static Stream<Arguments> badTokens() {
        long now = Instant.now().getEpochSecond();
        return Stream.of(
                Arguments.of("signed-by-another-key",
                        (Supplier<String>) () -> TestTokens.mint(TestTokens.OTHER_KEY, Map.of())),
                Arguments.of("signature-changed", (Supplier<String>) () -> {
                    String token = TestTokens.mint(Map.of());
                    return token.substring(0, token.length() - 4) + "AAAA";
                }),
                Arguments.of("another-issuer", (Supplier<String>) () -> TestTokens.mint(
                        claim("iss", "http://127.0.0.1:8180/realms/ledgergate"))),
                Arguments.of("expired", (Supplier<String>) () -> TestTokens.mint(claim("exp", now - 60))),
                Arguments.of("no-expiry", (Supplier<String>) () -> TestTokens.mint(claim("exp", null))),
                Arguments.of("no-subject", (Supplier<String>) () -> TestTokens.mint(claim("sub", null))),
                // Final pass (S04-B1): the same claim rules as the Python track.
                Arguments.of("blank-subject", (Supplier<String>) () -> TestTokens.mint(claim("sub", ""))),
                Arguments.of("string-expiry", (Supplier<String>) () -> TestTokens.mint(claim("exp",
                        String.valueOf(now + 300)))),
                Arguments.of("no-client", (Supplier<String>) () -> TestTokens.mint(claim("azp", null))),   // S05-B7
                Arguments.of("issued-in-the-future", (Supplier<String>) () -> TestTokens.mint(claim("iat",
                        now + 3600))),
                Arguments.of("hs256", (Supplier<String>) () -> TestTokens.mintHs256(
                        "a shared secret is not Keycloak's key, 32+ bytes long")),
                Arguments.of("alg-none", (Supplier<String>) TestTokens::unsigned),
                Arguments.of("hs256-with-the-public-key", (Supplier<String>) TestTokens::signedWithThePublicKey),
                Arguments.of("malformed", (Supplier<String>) () -> "not-a-token"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("badTokens")
    void aBadTokenIsRefused(String name, Supplier<String> token) {
        assertEquals(401, toolsList(token.get()).statusCode());
    }

    // --- The payment's state now names the signed-in user (the token's "sub"), not the customer_id argument.

    private static final String PAY = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{"
            + "\"name\":\"make_payment\",\"arguments\":{\"customer_id\":\"C-1004\",\"from_account_id\":\"A-2006\","
            + "\"to_account_id\":\"A-2007\",\"amount\":\"1.00\",\"reference\":\"Auth test\","
            + "\"idempotency_key\":\"auth-test-0001\"}," + META + "%s}}";

    private static final String PAYER = "ledgergate accounts:read payments:write";

    @Test
    void aConfirmationFromAnotherSignedInUserIsRefused() {
        JsonNode first = JSON.readTree(post(PAY.formatted(""), "tools/call", "make_payment",
                TestTokens.mint(Map.of("scope", PAYER))).body());           // Dara is asked to confirm
        String state = first.get("result").get("requestState").asString();
        String answer = ",\"inputResponses\":{\"confirm\":{\"action\":\"accept\",\"content\":{\"confirm\":true}}},"
                + "\"requestState\":" + JSON.writeValueAsString(state);
        JsonNode reply = JSON.readTree(post(PAY.formatted(answer), "tools/call", "make_payment",
                TestTokens.mint(Map.of("sub", TestTokens.ADA, "customer_id", "C-1001", "scope", PAYER))).body());
        // Ada sends Dara's confirmation: the state is checked first, so she learns nothing else
        assertEquals(-32602, reply.get("error").get("code").asInt());
        assertEquals("Invalid or expired requestState", reply.get("error").get("message").asString());
    }

    // --- The 401 a client can act on (RFC 6750 3 and 3.1, RFC 9728 5.1), and the metadata document (RFC 9728) ---

    private static final String METADATA_URL = "http://localhost:8080/.well-known/oauth-protected-resource/mcp";

    @Test
    void noTokenGetsTheMetadataAddressAndNoErrorCode() {
        HttpResponse<String> reply = toolsList(null);
        assertEquals(401, reply.statusCode());
        assertEquals("Bearer resource_metadata=\"" + METADATA_URL + "\", scope=\"ledgergate accounts:read\"",
                reply.headers().firstValue("WWW-Authenticate").orElseThrow());
    }

    @Test
    void aRefusedTokenGetsInvalidToken() {
        HttpResponse<String> reply = toolsList(TestTokens.mint(TestTokens.OTHER_KEY, Map.of()));
        assertEquals(401, reply.statusCode());
        assertEquals("Bearer error=\"invalid_token\", error_description=\"Invalid or expired access token\", "
                + "resource_metadata=\"" + METADATA_URL + "\", scope=\"ledgergate accounts:read\"", reply.headers().firstValue("WWW-Authenticate").orElseThrow());
    }

    @Test
    void aTokenWithinTheClockSkewIsAccepted() {
        assertEquals(200, toolsList(TestTokens.mint(claim("exp", Instant.now().getEpochSecond() - 5))).statusCode());
    }

    @Test
    void theMetadataDocumentNamesKeycloak() throws Exception {
        HttpResponse<String> reply = CLIENT.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port
                + "/.well-known/oauth-protected-resource/mcp")).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(200, reply.statusCode());
        assertEquals(JSON.readTree("{\"resource\":\"http://localhost:8080/mcp\","
                + "\"authorization_servers\":[\"http://localhost:8180/realms/ledgergate\"],"
                + "\"scopes_supported\":[\"ledgergate\",\"accounts:read\"],\"bearer_methods_supported\":[\"header\"],"
                + "\"resource_name\":\"LedgerGate\"}"), JSON.readTree(reply.body()));
    }

    @ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"", "/", "/other", "/mcp/", "/mcp/extra"})
    void noOtherMetadataAddressIsServed(String suffix) throws Exception {
        HttpResponse<String> reply = CLIENT.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port
                + "/.well-known/oauth-protected-resource" + suffix)).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(404, reply.statusCode());
    }

    // Final pass (S08-#18): a request from a web page of another site (its Origin header) is refused with 403.
    @Test
    void aForeignOriginIsRefused() throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/mcp"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2026-07-28")
                .header("Mcp-Method", "tools/list")
                .header("Authorization", "Bearer " + TestTokens.mint(Map.of()))
                .POST(HttpRequest.BodyPublishers.ofString(TOOLS_LIST));
        assertEquals(403, CLIENT.send(request.copy().header("Origin", "http://evil.example").build(),
                HttpResponse.BodyHandlers.ofString()).statusCode());
        assertEquals(200, CLIENT.send(request.build(), HttpResponse.BodyHandlers.ofString()).statusCode());
    }

    // Final pass (S11-#16): the version is checked first on both tracks: an old revision with a false Mcp-Name is
    // told the supported versions (-32022), not that a header does not match (-32020).
    @Test
    void anOldVersionWithAFalseNameIsToldTheSupportedVersions() throws Exception {
        String body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"list_accounts\","
                + "\"arguments\":{\"customer_id\":\"C-1004\"}," + META + "}}";
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/mcp"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2025-11-25")
                .header("Mcp-Method", "tools/call")
                .header("Mcp-Name", "get_branch_hours")
                .header("Authorization", "Bearer " + TestTokens.mint(Map.of()))
                .POST(HttpRequest.BodyPublishers.ofString(body)).build();
        HttpResponse<String> reply = CLIENT.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(400, reply.statusCode());
        JsonNode error = JSON.readTree(reply.body()).path("error");
        assertEquals(-32022, error.path("code").asInt());
        assertEquals(JSON.readTree("{\"supported\":[\"2026-07-28\"],\"requested\":\"2025-11-25\"}"), error.path("data"));
    }
}

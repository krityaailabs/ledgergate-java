package labs.ledgergate.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** Per-tool scopes (6.4): a valid token is not enough; the tool's scope must be in it. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ScopeGuardTest {

    private static final String METADATA = "http://localhost:8080/.well-known/oauth-protected-resource/mcp";

    @LocalServerPort
    private int port;

    @DynamicPropertySource
    static void keys(DynamicPropertyRegistry registry) {
        registry.add("ledgergate.auth.issuer", () -> TestTokens.ISSUER);
        registry.add("ledgergate.auth.resource", () -> TestTokens.RESOURCE);
        registry.add("ledgergate.auth.jwks-url", TestTokens::publishKeys);
    }

    private HttpResponse<String> call(String tool, String arguments, String scope, String headerName) {
        return McpCalls.call(port, tool, arguments, "", McpCalls.claims(scope), headerName);
    }

    private HttpResponse<String> call(String tool, String arguments, String scope) {
        return call(tool, arguments, scope, tool);
    }

    /** 10.9: an old client's initialize, with none of the modern headers, is told which versions we speak. */
    @Test
    void anOldHandshakeWithNoModernHeadersIsToldTheSupportedVersions() throws Exception {
        String token = TestTokens.mint(McpCalls.claims("ledgergate"));
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/mcp"))
                .header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .POST(HttpRequest.BodyPublishers.ofString("{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"initialize\","
                        + "\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},"
                        + "\"clientInfo\":{\"name\":\"old\",\"version\":\"1\"}}}"))
                .build();
        HttpResponse<String> reply = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(400, reply.statusCode());
        var error = McpCalls.JSON.readTree(reply.body()).path("error");
        assertEquals(-32022, error.path("code").asInt());
        assertEquals("2026-07-28", error.path("data").path("supported").path(0).asString());
        assertEquals("2025-11-25", error.path("data").path("requested").asString());
        assertTrue(error.path("message").asString().contains("supported protocol versions: 2026-07-28"));
    }

    @Test
    void aTokenWithoutAccountsReadCannotListAccounts() {
        HttpResponse<String> reply = call("list_accounts", "{\"customer_id\":\"C-1004\"}", "ledgergate");
        assertEquals(403, reply.statusCode());
        assertEquals("Bearer error=\"insufficient_scope\", scope=\"ledgergate accounts:read\", "
                + "resource_metadata=\"" + METADATA + "\", error_description=\"This tool needs the scope "
                + "accounts:read.\"", reply.headers().firstValue("WWW-Authenticate").orElseThrow());
        assertEquals("", reply.body());
        assertEquals("0", reply.headers().firstValue("Content-Length").orElse("0"));
    }

    @Test
    void aReadOnlyTokenCannotPay() {
        HttpResponse<String> reply = call("make_payment", "{\"customer_id\":\"C-1004\",\"from_account_id\":\"A-2006\","
                + "\"to_account_id\":\"A-2007\",\"amount\":\"1.00\",\"reference\":\"x\","
                + "\"idempotency_key\":\"scope-test-1\"}", "ledgergate accounts:read");
        assertEquals(403, reply.statusCode());
        String challenge = reply.headers().firstValue("WWW-Authenticate").orElseThrow();
        assertTrue(challenge.contains("scope=\"ledgergate payments:write\""), challenge);
        assertTrue(challenge.endsWith("error_description=\"This tool needs the scope payments:write.\""), challenge);
    }

    @Test
    void aPaymentsOnlyTokenCannotReadAPaymentRequest() {
        HttpResponse<String> reply = call("read_payment_request", "{\"url\":\"https://example.test/request.json\"}",
                "ledgergate payments:write");
        assertEquals(403, reply.statusCode());
        String challenge = reply.headers().firstValue("WWW-Authenticate").orElseThrow();
        assertTrue(challenge.contains("scope=\"ledgergate accounts:read\""), challenge);
        assertTrue(challenge.endsWith("error_description=\"This tool needs the scope accounts:read.\""), challenge);
    }

    @Test
    void transactionsNeedAccountsReadToo() {
        HttpResponse<String> reply = call("list_transactions", "{\"account_id\":\"A-2006\"}", "ledgergate");
        assertEquals(403, reply.statusCode());
        assertTrue(reply.headers().firstValue("WWW-Authenticate").orElseThrow().contains("scope=\"ledgergate accounts:read\""));
    }

    @Test
    void aStatementNeedsAccountsReadToo() {
        HttpResponse<String> reply = call("get_statement", "{\"account_id\":\"A-2006\",\"month\":\"2026-11\"}",
                "ledgergate");
        assertEquals(403, reply.statusCode(), reply.body());
        String challenge = reply.headers().firstValue("WWW-Authenticate").orElseThrow();
        assertTrue(challenge.contains("scope=\"ledgergate accounts:read\""), challenge);
        assertTrue(challenge.endsWith("error_description=\"This tool needs the scope accounts:read.\""), challenge);
    }

    @Test
    void aTokenWithTheScopeReachesTheTool() {
        HttpResponse<String> reply = call("list_accounts", "{\"customer_id\":\"C-1004\"}", "ledgergate accounts:read");
        assertEquals(200, reply.statusCode(), reply.body());
    }

    @Test
    void theBranchToolsNeedOnlyAValidToken() {
        assertEquals(200, call("get_branch_hours", "{\"branch_id\":\"B-01\"}", "ledgergate").statusCode());
    }

    @Test
    void aNameInTheHeaderThatIsNotTheNameInTheBodyIsLeftToTheProtocolChecks() {
        HttpResponse<String> reply = call("list_accounts", "{\"customer_id\":\"C-1004\"}", "ledgergate",
                "get_branch_hours");
        assertFalse(reply.statusCode() == 403, "the protocol error comes first: " + reply.statusCode());
    }

    @Test
    void everyToolHasItsScopeInOneMap() {
        assertEquals(java.util.List.of("ledgergate", "accounts:read"), ToolScopes.needed("get_account"));
        assertEquals(java.util.List.of("ledgergate", "payments:write"), ToolScopes.needed("make_payment"));
        assertEquals(java.util.List.of("ledgergate"), ToolScopes.needed("get_branch_hours"));
        assertEquals(java.util.List.of("ledgergate", "accounts:read"), ToolScopes.needed("read_payment_request"));
        assertEquals(java.util.List.of("ledgergate", "accounts:read"), ToolScopes.needed("list_cards"));   // S06-B1
    }
}

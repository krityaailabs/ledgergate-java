package labs.ledgergate.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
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

/** Per-tool scopes (6.4): a valid token is not enough; the tool's scope must be in it. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ScopeGuardTest {

    private static final HttpClient CLIENT = HttpClient.newHttpClient();
    private static final String META = "\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\","
            + "\"io.modelcontextprotocol/clientInfo\":{\"name\":\"scope-test\",\"version\":\"1.0.0\"},"
            + "\"io.modelcontextprotocol/clientCapabilities\":{\"elicitation\":{\"form\":{}}}}";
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
        String body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"" + tool
                + "\",\"arguments\":" + arguments + "," + META + "}}";
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/mcp"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2026-07-28")
                .header("Mcp-Method", "tools/call")
                .header("Mcp-Name", headerName)
                .header("Authorization", "Bearer " + TestTokens.mint(Map.of("scope", scope)))
                .POST(HttpRequest.BodyPublishers.ofString(body)).build();
        try {
            return CLIENT.send(request, HttpResponse.BodyHandlers.ofString());
        }
        catch (IOException | InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }

    private HttpResponse<String> call(String tool, String arguments, String scope) {
        return call(tool, arguments, scope, tool);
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
    }
}

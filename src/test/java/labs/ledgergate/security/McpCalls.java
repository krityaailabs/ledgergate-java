package labs.ledgergate.security;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** One tools/call over HTTP with a test token, for the tests that check what a signed-in user may do. */
final class McpCalls {

    static final JsonMapper JSON = JsonMapper.builder().build();
    private static final HttpClient CLIENT = HttpClient.newHttpClient();
    private static final String META = "\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\","
            + "\"io.modelcontextprotocol/clientInfo\":{\"name\":\"test\",\"version\":\"1.0.0\"},"
            + "\"io.modelcontextprotocol/clientCapabilities\":{\"elicitation\":{\"form\":{}}}}";

    private McpCalls() {
    }

    /** Claims of a user: Dara by default; scope as given. */
    static Map<String, Object> claims(String scope) {
        return Map.of("scope", scope);
    }

    static Map<String, Object> ada(String scope) {
        return Map.of("scope", scope, "sub", TestTokens.ADA, "customer_id", "C-1001");
    }

    /** Any extra members of "params" (inputResponses, requestState) go in as raw JSON after the arguments. */
    static HttpResponse<String> call(int port, String tool, String arguments, String extraParams,
            Map<String, Object> claims, String mcpName) {
        String body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"" + tool
                + "\",\"arguments\":" + arguments + "," + META + extraParams + "}}";
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/mcp"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2026-07-28")
                .header("Mcp-Method", "tools/call")
                .header("Mcp-Name", mcpName)
                .header("Authorization", "Bearer " + TestTokens.mint(claims))
                .POST(HttpRequest.BodyPublishers.ofString(body)).build();
        try {
            return CLIENT.send(request, HttpResponse.BodyHandlers.ofString());
        }
        catch (IOException | InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A request with no arguments (tools/list, server/discover) and the given bearer token, signed or not. */
    static HttpResponse<String> post(int port, String method, String token) {
        String body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"" + method + "\",\"params\":{" + META + "}}";
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/mcp"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2026-07-28")
                .header("Mcp-Method", method)
                .header("Authorization", "Bearer " + token)
                .POST(HttpRequest.BodyPublishers.ofString(body)).build();
        try {
            return CLIENT.send(request, HttpResponse.BodyHandlers.ofString());
        }
        catch (IOException | InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }

    static HttpResponse<String> call(int port, String tool, String arguments, Map<String, Object> claims) {
        return call(port, tool, arguments, "", claims, tool);
    }

    /** The text of a tool error ("isError" result), or null when the call did not end in one. */
    static String toolError(HttpResponse<String> reply) {
        JsonNode result = JSON.readTree(reply.body()).path("result");
        return result.path("isError").asBoolean(false) ? result.path("content").path(0).path("text").asString().strip() : null;
    }
}

package labs.ledgergate.security;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Fingerprints of LedgerGate's tool definitions (lecture 8.2).
 *
 * A model reads every field of a tool definition as instructions: the name, title and description, every
 * parameter name and description, the output schema and the hints. A change to any of them must be seen by a
 * reviewer, so this test asks the running server for tools/list, fingerprints each definition as it is served
 * and compares the result with the reviewed fingerprints in security/tools.lock.json.
 *
 * To accept a change you have reviewed, rewrite the lock file in the same commit:
 *
 *     ./mvnw test -Dtest=ToolDefinitionsTest -Dtools.lock.write=true
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ToolDefinitionsTest {

    private static final Path LOCK_FILE = Path.of("security", "tools.lock.json");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @LocalServerPort
    private int port;

    @DynamicPropertySource
    static void keys(DynamicPropertyRegistry registry) {
        registry.add("ledgergate.auth.issuer", () -> TestTokens.ISSUER);
        registry.add("ledgergate.auth.resource", () -> TestTokens.RESOURCE);
        registry.add("ledgergate.auth.jwks-url", TestTokens::publishKeys);
    }

    /** Tool name to "sha256:" and the hash of the whole definition as canonical JSON (sorted keys, no spaces). */
    private Map<String, String> served() throws Exception {
        String body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{\"_meta\":{"
                + "\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\","
                + "\"io.modelcontextprotocol/clientInfo\":{\"name\":\"tool-lock\",\"version\":\"1.0.0\"},"
                + "\"io.modelcontextprotocol/clientCapabilities\":{}}}}";
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/mcp"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2026-07-28")
                .header("Mcp-Method", "tools/list")
                .header("Authorization", "Bearer " + TestTokens.mint(Map.of()))
                .POST(HttpRequest.BodyPublishers.ofString(body)).build();
        HttpResponse<String> reply = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
        assertTrue(reply.statusCode() == 200, "tools/list answered " + reply.statusCode() + ": " + reply.body());
        Map<String, String> out = new TreeMap<>();
        for (JsonNode tool : JSON.readTree(reply.body()).path("result").path("tools")) {
            out.put(tool.path("name").asString(), fingerprint(tool));
        }
        return out;
    }

    static String fingerprint(JsonNode definition) throws NoSuchAlgorithmException {
        StringBuilder text = new StringBuilder();
        canonical(definition, text);
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(text.toString().getBytes(StandardCharsets.UTF_8));
        return "sha256:" + HexFormat.of().formatHex(digest);
    }

    private static void canonical(JsonNode node, StringBuilder out) {
        if (node.isObject()) {
            out.append('{');
            String comma = "";
            for (String name : new TreeSet<>(node.propertyNames())) {
                out.append(comma).append(JSON.writeValueAsString(name)).append(':');
                canonical(node.get(name), out);
                comma = ",";
            }
            out.append('}');
        }
        else if (node.isArray()) {
            out.append('[');
            String comma = "";
            for (JsonNode item : node) {
                out.append(comma);
                canonical(item, out);
                comma = ",";
            }
            out.append(']');
        }
        else {
            out.append(JSON.writeValueAsString(node));
        }
    }

    private static Map<String, String> reviewed() throws IOException {
        Map<String, String> out = new TreeMap<>();
        JSON.readTree(Files.readString(LOCK_FILE, StandardCharsets.UTF_8))
                .properties().forEach(e -> out.put(e.getKey(), e.getValue().asString()));
        return out;
    }

    @Test
    void everyToolDefinitionIsTheOneThatWasReviewed() throws Exception {
        Map<String, String> found = served();
        if (Boolean.getBoolean("tools.lock.write")) {
            StringBuilder text = new StringBuilder("{\n");
            String comma = "";
            for (Map.Entry<String, String> e : found.entrySet()) {
                text.append(comma).append("  \"").append(e.getKey()).append("\": \"").append(e.getValue()).append('"');
                comma = ",\n";
            }
            Files.writeString(LOCK_FILE, text.append("\n}\n").toString(), StandardCharsets.UTF_8);
            System.out.println("wrote " + found.size() + " fingerprints to " + LOCK_FILE.getFileName());
            return;
        }
        Map<String, String> lock = reviewed();
        List<String> problems = new ArrayList<>();
        for (String name : found.keySet()) {
            if (!lock.containsKey(name)) {
                problems.add("added: " + name);
            }
            else if (!lock.get(name).equals(found.get(name))) {
                problems.add("changed: " + name);
            }
        }
        for (String name : lock.keySet()) {
            if (!found.containsKey(name)) {
                problems.add("removed: " + name);
            }
        }
        assertTrue(problems.isEmpty(), "Tool definitions differ from security/tools.lock.json (" + String.join(", ", problems)
                + "). If the change is reviewed, rewrite the lock file: ./mvnw test -Dtest=ToolDefinitionsTest "
                + "-Dtools.lock.write=true");
    }
}

package labs.ledgergate.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.spi.LoggingEvent;
import com.sun.net.httpserver.HttpServer;
import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.api.trace.propagation.W3CTraceContextPropagator;
import io.opentelemetry.context.Context;
import io.opentelemetry.context.Scope;
import io.opentelemetry.context.propagation.ContextPropagators;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import io.opentelemetry.sdk.metrics.SdkMeterProvider;
import io.opentelemetry.sdk.metrics.data.MetricData;
import io.opentelemetry.sdk.testing.exporter.InMemoryMetricReader;
import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import io.opentelemetry.sdk.trace.data.SpanData;
import io.opentelemetry.sdk.trace.export.SimpleSpanProcessor;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;

import labs.ledgergate.observe.Audit;
import labs.ledgergate.observe.JsonLogFormatter;
import labs.ledgergate.observe.Telemetry;

/** Section 12: the span, the metrics, the audit log and the log lines, read back from in-memory exporters. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class TelemetryTest {

    private static final String TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736";
    private static final String PARENT = "00-" + TRACE_ID + "-00f067aa0ba902b7-01";
    private static final InMemorySpanExporter SPANS = InMemorySpanExporter.create();
    private static final InMemoryMetricReader METRICS = InMemoryMetricReader.create();
    private static final OpenTelemetrySdk SDK = OpenTelemetrySdk.builder()
            .setTracerProvider(SdkTracerProvider.builder().addSpanProcessor(SimpleSpanProcessor.create(SPANS)).build())
            .setMeterProvider(SdkMeterProvider.builder().registerMetricReader(METRICS).build())
            .setPropagators(ContextPropagators.create(W3CTraceContextPropagator.getInstance()))
            .build();

    @LocalServerPort
    private int port;
    @TempDir
    Path dir;
    private String savedAuditFile;

    @DynamicPropertySource
    static void keys(DynamicPropertyRegistry registry) {
        registry.add("ledgergate.auth.issuer", () -> TestTokens.ISSUER);
        registry.add("ledgergate.auth.resource", () -> TestTokens.RESOURCE);
        registry.add("ledgergate.auth.jwks-url", TestTokens::publishKeys);
    }

    @BeforeEach
    void install() {
        Telemetry.install(SDK);   // after the application started, which installed a no-op (no endpoint is set)
        SPANS.reset();
        savedAuditFile = System.getProperty("ledgergate.audit.file");
        System.setProperty("ledgergate.audit.file", dir.resolve("audit.jsonl").toString());
    }

    @AfterEach
    void restoreAuditFile() {
        System.setProperty("ledgergate.audit.file", savedAuditFile);
    }

    @AfterAll
    static void uninstall() {
        Telemetry.install(OpenTelemetry.noop());
    }

    // --- helpers ---------------------------------------------------------------------------------------------

    private HttpResponse<String> call(String tool, String arguments, String meta, String token) {
        String body = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"" + tool
                + "\",\"arguments\":" + arguments + ",\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":"
                + "\"2026-07-28\",\"io.modelcontextprotocol/clientInfo\":{\"name\":\"test\",\"version\":\"1.0.0\"},"
                + "\"io.modelcontextprotocol/clientCapabilities\":{}" + meta + "}}}";
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/mcp"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2026-07-28")
                .header("Mcp-Method", "tools/call")
                .header("Mcp-Name", tool)
                .POST(HttpRequest.BodyPublishers.ofString(body));
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        try {
            return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.ofString());
        }
        catch (IOException | InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }

    private HttpResponse<String> call(String tool, String arguments) {
        return call(tool, arguments, "", TestTokens.mint(McpCalls.claims("ledgergate accounts:read")));
    }

    private static SpanData serverSpan(String tool) {
        return SPANS.getFinishedSpanItems().stream()
                .filter(s -> s.getKind() == SpanKind.SERVER && s.getName().equals("tools/call " + tool))
                .reduce((first, second) -> second).orElseThrow();
    }

    private static List<Attributes> points(String metric) {
        List<Attributes> out = new ArrayList<>();
        for (MetricData data : METRICS.collectAllMetrics()) {
            if (data.getName().equals(metric)) {
                data.getData().getPoints().forEach(p -> out.add(p.getAttributes()));
            }
        }
        return out;
    }

    private List<JsonNode> records() throws IOException {
        Path file = dir.resolve("audit.jsonl");
        if (!Files.exists(file)) {
            return List.of();
        }
        List<JsonNode> out = new ArrayList<>();
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            out.add(McpCalls.JSON.readTree(line));
        }
        return out;
    }

    private static String attr(SpanData span, String key) {
        return span.getAttributes().get(AttributeKey.stringKey(key));
    }

    // --- spans -----------------------------------------------------------------------------------------------

    @Test
    void aToolCallIsOneServerSpanNamedAfterTheTool() {
        assertEquals(200, call("list_accounts", "{\"customer_id\":\"C-1004\"}").statusCode());
        SpanData span = serverSpan("list_accounts");
        assertEquals(SpanKind.SERVER, span.getKind());
        assertEquals("tools/call", attr(span, "mcp.method.name"));
        assertEquals("list_accounts", attr(span, "gen_ai.tool.name"));
        assertEquals("execute_tool", attr(span, "gen_ai.operation.name"));
        assertEquals("2026-07-28", attr(span, "mcp.protocol.version"));
        assertEquals("7", attr(span, "jsonrpc.request.id"));
        assertEquals("ledgergate-lab", attr(span, "ledgergate.client.id"));
        assertEquals(StatusCode.UNSET, span.getStatus().getStatusCode());
    }

    @Test
    void theParentComesFromMeta() {
        call("list_accounts", "{\"customer_id\":\"C-1004\"}", ",\"traceparent\":\"" + PARENT + "\"",
                TestTokens.mint(McpCalls.claims("ledgergate accounts:read")));
        SpanData span = serverSpan("list_accounts");
        assertEquals(TRACE_ID, span.getTraceId());
        assertEquals("00f067aa0ba902b7", span.getParentSpanId());
    }

    @Test
    void aToolErrorMarksTheSpan() {
        HttpResponse<String> reply = call("get_account", "{\"account_id\":\"A-9999\"}");
        assertEquals(200, reply.statusCode());                       // the HTTP status says nothing went wrong
        SpanData span = serverSpan("get_account");
        assertEquals("tool_error", attr(span, "error.type"));
        assertEquals(StatusCode.ERROR, span.getStatus().getStatusCode());
    }

    @Test
    void theSpanKeepsTheExactClient() {
        String client = "http://client-site/budget-helper.json";
        call("list_accounts", "{\"customer_id\":\"C-1004\"}", "",
                TestTokens.mint(Map.of("scope", "ledgergate accounts:read", "azp", client)));
        assertEquals(client, attr(serverSpan("list_accounts"), "ledgergate.client.id"));
    }

    // --- metrics ---------------------------------------------------------------------------------------------

    @Test
    void theDurationMetricHasMethodToolAndClientLabels() {
        call("list_accounts", "{\"customer_id\":\"C-1004\"}");
        assertTrue(points("mcp.server.operation.duration").contains(Attributes.builder()
                .put("mcp.method.name", "tools/call").put("gen_ai.tool.name", "list_accounts")
                .put("ledgergate.client.id", "ledgergate-lab").build()));
    }

    @Test
    void noCustomerOrAccountIsEverALabel() {
        call("list_accounts", "{\"customer_id\":\"C-1004\"}");
        call("get_account", "{\"account_id\":\"A-2006\"}");
        for (String metric : List.of("mcp.server.operation.duration", "ledgergate.auth.refusals")) {
            for (Attributes labels : points(metric)) {
                labels.forEach((key, value) -> assertFalse(String.valueOf(value).matches(".*[CA]-\\d{4}.*"),
                        metric + " " + key + "=" + value));
            }
        }
    }

    static Stream<Arguments> refusals() {
        long past = Instant.now().getEpochSecond() - 3600;
        return Stream.of(
                Arguments.of("missing", null),
                Arguments.of("malformed", "not-a-token"),
                Arguments.of("signature", TestTokens.mint(TestTokens.OTHER_KEY, Map.of())),
                Arguments.of("expired", TestTokens.mint(Map.of("exp", past))),
                Arguments.of("issuer", TestTokens.mint(Map.of("iss", "http://localhost:9999/realms/other"))),
                Arguments.of("audience", TestTokens.mint(Map.of("aud", "http://localhost:9999/mcp"))),
                // Section 13: no aud claim at all (a client scope removed at Keycloak) is audience too, as on Python.
                Arguments.of("audience", TestTokens.mint(noAudience())));
    }

    private static Map<String, Object> noAudience() {
        Map<String, Object> changes = new java.util.HashMap<>();
        changes.put("aud", null);
        return changes;
    }

    @ParameterizedTest
    @MethodSource("refusals")
    void aRefusedTokenIsCountedButNotAudited(String reason, String token) throws IOException {
        assertEquals(401, call("list_accounts", "{\"customer_id\":\"C-1004\"}", "", token).statusCode());
        assertTrue(points("ledgergate.auth.refusals").contains(Attributes.builder().put("reason", reason)
                .put("http.response.status_code", 401L).build()), reason);
        // No verified identity: one audit record per anonymous request would let anyone fill the audit volume.
        assertTrue(records().isEmpty(), records().toString());
    }

    @Test
    void theMetricTakesItsClientThroughTheLabelRule() {
        String client = "http://client-site/budget-helper.json";
        call("list_accounts", "{\"customer_id\":\"C-1004\"}", "",
                TestTokens.mint(Map.of("scope", "ledgergate accounts:read", "azp", client)));
        // Which clients keep their name is the lab's (LabWorksheetTest, s12); that the metric uses the rule is this.
        assertTrue(points("mcp.server.operation.duration").stream()
                .anyMatch(p -> Telemetry.clientLabel(client).equals(p.get(AttributeKey.stringKey("ledgergate.client.id")))));
    }

    @Test
    void anUnknownToolOrMethodIsOtherOnTheMetricAndInTheRecord() throws IOException {
        String name = "no_such_tool_8f3a";
        call(name, "{}");
        for (Attributes labels : points("mcp.server.operation.duration")) {
            assertFalse(labels.asMap().containsValue(name), labels.toString());
        }
        assertTrue(points("mcp.server.operation.duration").stream()
                .anyMatch(p -> "other".equals(p.get(AttributeKey.stringKey("gen_ai.tool.name")))));
        assertEquals("other", records().getLast().path("tool").asString());
        assertEquals("other", Telemetry.methodLabel("x/y"));
        assertEquals("tools/call", Telemetry.methodLabel("tools/call"));
        assertEquals("get_branch_hours", Telemetry.toolLabel("get_branch_hours"));
    }

    @Test
    void aDamagedAuditFileStopsPaymentsButNotReads() throws IOException {
        Files.writeString(dir.resolve("audit.jsonl"), "{\"hash\": \"torn");   // a last line cut short
        HttpResponse<String> reply = call("list_accounts", "{\"customer_id\":\"C-1004\"}");
        assertEquals(200, reply.statusCode());
        assertFalse(reply.body().contains("\"isError\":true"), reply.body());
        assertThrows(Audit.Unavailable.class, () -> Audit.paymentAuthorised(Audit.Who.NOBODY,
                Map.of("amount", "1.00"), Span.getInvalid().getSpanContext()));
    }

    @Test
    void aMissingScopeIsCountedAndAudited() throws IOException {
        call("list_accounts", "{\"customer_id\":\"C-1004\"}", "", TestTokens.mint(McpCalls.claims("ledgergate")));
        assertTrue(points("ledgergate.auth.refusals").contains(Attributes.builder().put("reason", "scope")
                .put("http.response.status_code", 403L).build()));
        JsonNode last = records().getLast();
        assertEquals("refused:scope", last.path("outcome").asString());
        assertEquals(TestTokens.DARA, last.path("actor").asString());
    }

    // --- the audit log ---------------------------------------------------------------------------------------

    @Test
    void anAuditRecordSaysWhoAndWhatButNeverTheToken() throws IOException {
        String token = TestTokens.mint(McpCalls.claims("ledgergate accounts:read"));
        call("list_accounts", "{\"customer_id\":\"C-1004\"}", ",\"traceparent\":\"" + PARENT + "\"", token);
        JsonNode record = records().getLast();
        assertEquals(TestTokens.DARA, record.path("actor").asString());
        assertEquals("ledgergate-lab", record.path("client").asString());
        assertEquals("C-1004", record.path("customer").asString());
        assertEquals("list_accounts", record.path("tool").asString());
        assertEquals("success", record.path("outcome").asString());
        assertEquals(TRACE_ID, record.path("trace_id").asString());
        assertEquals(Audit.argsDigest(Map.of("customer_id", "C-1004")), record.path("args_digest").asString());
        String line = Files.readString(dir.resolve("audit.jsonl"));
        assertFalse(line.contains(token));
        assertFalse(line.contains("C-1004\"}"));       // the arguments themselves are not stored
    }

    @Test
    void eachRecordCarriesTheHashOfTheOneBefore() throws IOException {
        call("list_accounts", "{\"customer_id\":\"C-1004\"}");
        call("get_account", "{\"account_id\":\"A-9999\"}");
        List<JsonNode> records = records();
        assertEquals(2, records.size());
        assertEquals(Audit.GENESIS, records.get(0).path("prev").asString());
        assertEquals(records.get(0).path("hash").asString(), records.get(1).path("prev").asString());
    }

    @Test
    void theCanonicalFormIsPythonsJsonDumps() {
        // python: json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        Map<String, Object> value = Map.of("b", "é \"q\" \\ \n", "a", List.of(1, true), "c", Map.of("z", "", "y", 2));
        assertEquals("{\"a\":[1,true],\"b\":\"é \\\"q\\\" \\\\ \\n\",\"c\":{\"y\":2,\"z\":\"\"}}",
                new String(Audit.canonical(value), StandardCharsets.UTF_8));
    }

    // --- outbound calls --------------------------------------------------------------------------------------

    @Test
    void outboundCallsAreClientSpansAndCarryTraceparent() throws Exception {
        List<String> seen = new ArrayList<>();
        HttpServer stub = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        stub.createContext("/", exchange -> {
            seen.add(exchange.getRequestHeaders().getFirst("traceparent"));
            byte[] body = (exchange.getRequestURI().getPath().endsWith("/token")
                    ? "{\"access_token\":\"exchanged\"}" : "{\"cards\":[]}").getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        stub.start();
        try {
            String base = "http://127.0.0.1:" + stub.getAddress().getPort();
            CardsClient client = new CardsClient("", base + "/cards", base + "/realms/ledgergate", TestTokens.RESOURCE,
                    "secret");
            Span parent = Telemetry.outboundTracer().spanBuilder("parent").startSpan();
            try (Scope scope = parent.makeCurrent()) {
                client.cardsFor("user-token", Context.current());
            }
            parent.end();
            List<SpanData> clients = SPANS.getFinishedSpanItems().stream()
                    .filter(s -> s.getKind() == SpanKind.CLIENT).toList();
            assertEquals(List.of("POST /realms/ledgergate/protocol/openid-connect/token", "GET /cards"),
                    clients.stream().map(SpanData::getName).toList());
            assertEquals(2, seen.size());
            for (int i = 0; i < 2; i++) {
                assertNotNull(seen.get(i));
                assertEquals(parent.getSpanContext().getTraceId(), seen.get(i).split("-")[1]);
                assertEquals(clients.get(i).getSpanId(), seen.get(i).split("-")[2]);
                assertEquals(parent.getSpanContext().getSpanId(), clients.get(i).getParentSpanId());
            }
        }
        finally {
            stub.stop(0);
        }
    }

    // Final pass (S12-#5, #15): a refusal from Cards is a status on the span, the same on both tracks, and no
    // exception message is put on the span.
    @Test
    void anHttpErrorFromCardsIsItsStatusOnTheSpan() throws Exception {
        HttpServer stub = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        stub.createContext("/", exchange -> {
            exchange.sendResponseHeaders(503, -1);
            exchange.close();
        });
        stub.start();
        try {
            String base = "http://127.0.0.1:" + stub.getAddress().getPort();
            CardsClient client = new CardsClient("", base + "/cards", base + "/realms/ledgergate", TestTokens.RESOURCE,
                    "secret");
            org.junit.jupiter.api.Assertions.assertThrows(CardsClient.Unavailable.class,
                    () -> client.cardsFor("user-token", Context.current()));
            SpanData span = SPANS.getFinishedSpanItems().stream().filter(s -> s.getKind() == SpanKind.CLIENT)
                    .findFirst().orElseThrow();
            assertEquals(503L, span.getAttributes().get(io.opentelemetry.api.common.AttributeKey.longKey(
                    "http.response.status_code")));
            assertEquals("503", attr(span, "error.type"));
            assertTrue(span.getEvents().isEmpty());
        }
        finally {
            stub.stop(0);
        }
    }

    // Final pass (S12-#17): the canonical JSON of values that are not strings, the same bytes as the Python track's.
    @Test
    void canonicalJsonOfNumbersListsAndNonAsciiIsPythons() {
        Map<String, Object> value = new java.util.HashMap<>();
        value.put("b", 5);
        value.put("a", java.util.Arrays.asList(true, null, 1.5));
        value.put("c", "\u00e9\n");
        value.put("account_id", "A-2006");
        value.put("limit", 5);
        assertEquals("{\"a\":[true,null,1.5],\"account_id\":\"A-2006\",\"b\":5,\"c\":\"\u00e9\\n\",\"limit\":5}",
                new String(Audit.canonical(value), StandardCharsets.UTF_8));
        assertEquals("921657f40939b0a4d9931a19f1236a1c7332d2846b9b874257810ea6a1588159", Audit.argsDigest(value));
    }

    // --- log lines -------------------------------------------------------------------------------------------

    @Test
    void aLogLineIsJsonWithTheTraceId() {
        LoggerContext context = new LoggerContext();
        LoggingEvent event = new LoggingEvent("x", context.getLogger("labs.ledgergate.security.SecurityConfig"),
                Level.WARN, "Refused an access token", null, null);
        event.setMDCPropertyMap(Map.of(JsonLogFormatter.REFUSAL_REASON, "expired"));
        Span span = Telemetry.outboundTracer().spanBuilder("request").startSpan();
        String line;
        try (Scope scope = span.makeCurrent()) {
            line = new JsonLogFormatter().format(event);
        }
        span.end();
        JsonNode json = McpCalls.JSON.readTree(line);
        assertEquals("WARNING", json.path("level").asString());
        assertEquals("Refused an access token", json.path("message").asString());
        assertEquals(span.getSpanContext().getTraceId(), json.path("trace_id").asString());
        assertEquals(span.getSpanContext().getSpanId(), json.path("span_id").asString());
        assertEquals("expired", json.path("refusal_reason").asString());
        assertTrue(line.endsWith("\n") && !line.strip().contains("\n"));
    }

    @Test
    void setupInstallsNothingWithoutAnEndpoint() {
        // The tests run without OTEL_EXPORTER_OTLP_ENDPOINT: setup gives the no-op, which exports nothing.
        assertEquals(OpenTelemetry.noop(), Telemetry.setup("0.1.0"));
        Telemetry.install(SDK);
    }
}

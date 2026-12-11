package labs.ledgergate.observe;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.metrics.DoubleHistogram;
import io.opentelemetry.api.metrics.LongCounter;
import io.opentelemetry.api.metrics.Meter;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.context.propagation.TextMapPropagator;
import io.opentelemetry.sdk.autoconfigure.AutoConfiguredOpenTelemetrySdk;
import io.opentelemetry.sdk.resources.Resource;
import tools.jackson.databind.JsonNode;

/**
 * Section 12: what LedgerGate tells the people who run it. Traces and metrics, sent with OpenTelemetry.
 *
 * <p>The MCP Java SDK records no spans of its own, so {@link McpTelemetryFilter} makes the one span per MCP request
 * the OpenTelemetry conventions for MCP describe: "tools/call list_cards", kind SERVER, its parent taken from the
 * request's _meta. Without an SDK and an exporter those spans go nowhere. {@link #setup} adds both, and only when
 * OTEL_EXPORTER_OTLP_ENDPOINT is set (the observability overlay sets it), so tests and earlier labs are unchanged.
 *
 * <p>Everything leaves the process as OTLP over HTTP, to the OpenTelemetry Collector. Which backend stores it
 * (Jaeger, Prometheus, anything else) is the Collector's business, not the server's.
 */
public final class Telemetry {

    public static final String SERVICE_NAME = "ledgergate";
    /**
     * Histogram buckets for durations in seconds: LedgerGate's own, 5 ms to 10 s, finer at the fast end where tool
     * calls land (the conventions advise a coarser 10 ms to 300 s). The SDK's own default boundaries (0, 5, 10, 25,
     * ...) suit milliseconds and would put every tool call in the first one.
     */
    static final List<Double> DURATION_BUCKETS = List.of(0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75,
            1.0, 2.5, 5.0, 7.5, 10.0);
    /** The clients set up in the bank's realm in advance. A metric label takes one of these names, or "other". */
    public static final Set<String> KNOWN_CLIENTS = Set.of("ledgergate-lab", "ledgergate-short-lived",
            "tidewater-ledger-sync", "bank-reconciler");
    public static final String OTHER_CLIENT = "other";
    /**
     * The MCP methods a label may name. A method or tool name comes from the request body, so anything else is
     * "other": otherwise any signed-in client could make a new series per request.
     */
    public static final Set<String> MCP_METHODS = Set.of("server/discover", "tools/list", "tools/call",
            "resources/list", "resources/templates/list", "resources/read", "prompts/list", "prompts/get",
            "completion/complete", "subscriptions/listen");
    public static final String OTHER = "other";
    private static volatile Set<String> tools = Set.of();

    private static volatile Instruments now = new Instruments(OpenTelemetry.noop());

    private Telemetry() {
    }

    /**
     * Install the OpenTelemetry SDK with OTLP exporters, if an endpoint is configured. Returns what was installed:
     * the SDK, or a no-op when there is no endpoint.
     */
    public static OpenTelemetry setup(String version) {
        if (System.getenv("OTEL_EXPORTER_OTLP_ENDPOINT") == null
                || "true".equals(System.getenv("OTEL_SDK_DISABLED"))) {
            return install(OpenTelemetry.noop());
        }
        OpenTelemetry sdk = AutoConfiguredOpenTelemetrySdk.builder()
                // OTLP over HTTP, as on the Python track; this server writes no OpenTelemetry logs.
                .addPropertiesSupplier(() -> Map.of("otel.exporter.otlp.protocol", "http/protobuf",
                        "otel.logs.exporter", "none"))
                // Who is speaking. service.version marks a release on the dashboard. The environment
                // (OTEL_RESOURCE_ATTRIBUTES, OTEL_SERVICE_NAME) may override any of the three.
                .addResourceCustomizer((resource, config) -> {
                    Map<String, String> fromEnv = new HashMap<>(config.getMap("otel.resource.attributes"));
                    String name = config.getString("otel.service.name");
                    if (name != null) {
                        fromEnv.put("service.name", name);
                    }
                    var env = Attributes.builder();
                    fromEnv.forEach(env::put);
                    return resource.merge(Resource.create(Attributes.of(
                            AttributeKey.stringKey("service.name"), SERVICE_NAME,
                            AttributeKey.stringKey("service.version"), version,
                            AttributeKey.stringKey("service.instance.id"), hostname())))
                            .merge(Resource.create(env.build()));
                })
                // The sampler is the SDK's default: parent-based, always on. Every trace is kept, which suits a lab.
                // Metrics are sent every OTEL_METRIC_EXPORT_INTERVAL milliseconds (60 s by default; 5 s in the lab).
                .setResultAsGlobal()
                .build()
                .getOpenTelemetrySdk();
        return install(sdk);
    }

    /** Use this OpenTelemetry from now on (setup calls it; tests call it with an in-memory one). */
    public static OpenTelemetry install(OpenTelemetry otel) {
        now = new Instruments(otel);
        return otel;
    }

    private static String hostname() {
        try {
            return InetAddress.getLocalHost().getHostName();
        }
        catch (UnknownHostException e) {
            return "unknown";
        }
    }

    /**
     * The convention's error.type for one MCP response: null when it succeeded.
     *
     * <p>A JSON-RPC error is its code as text ("-32602"). A tool result with isError true travels inside a
     * successful HTTP response; the convention names it "tool_error", and it is the failure the HTTP status cannot
     * show (lecture 12.1).
     */
    public static String errorType(JsonNode response) {
        if (response == null) {
            return null;
        }
        JsonNode code = response.path("error").path("code");
        if (code.isNumber()) {
            return code.asString();
        }
        // TODO(lab s12): a result with "isError": true is the error type "tool_error".
        if (response.path("result").path("isError").asBoolean(false)) {
            return "tool_error";
        }
        return null;
    }

    /**
     * The client, as a metric label. Only the clients the bank set up in advance keep their name.
     *
     * <p>A metric label must come from a small, fixed set of values: every new value makes a new time series.
     * Client ID Metadata Documents and dynamic registration let anyone mint a new client ID, so those all become
     * "other". Spans and the audit log keep the exact client.
     */
    /** The tools this server registered (TelemetryConfig sets them at start): the only names a label keeps. */
    public static void setTools(Set<String> names) {
        tools = Set.copyOf(names);
    }

    public static String toolLabel(String tool) {
        return tool != null && tools.contains(tool) ? tool : OTHER;
    }

    public static String methodLabel(String method) {
        return method != null && MCP_METHODS.contains(method) ? method : OTHER;
    }

    public static String clientLabel(String client) {
        // TODO(lab s12): only a client in KNOWN_CLIENTS keeps its name; any other client, or none, is OTHER_CLIENT.
        return client != null && KNOWN_CLIENTS.contains(client) ? client : OTHER_CLIENT;
    }

    static Tracer tracer() {
        return now.tracer;
    }

    static TextMapPropagator propagator() {
        return now.propagator;
    }

    /** For outbound calls: the tracer and the propagator that writes the traceparent header. */
    public static Tracer outboundTracer() {
        return now.tracer;
    }

    public static TextMapPropagator outboundPropagator() {
        return now.propagator;
    }

    static DoubleHistogram duration() {
        return now.duration;
    }

    /** Every request refused before it reaches a tool, by reason. Never a customer, token or request id. */
    public static void countRefusal(String reason, int status) {
        now.refusals.add(1, Attributes.of(AttributeKey.stringKey("reason"), reason,
                AttributeKey.longKey("http.response.status_code"), (long) status));
    }

    static void countAuditFailure() {
        now.auditFailures.add(1);
    }

    /** The instruments, made from one OpenTelemetry. */
    private static final class Instruments {
        final Tracer tracer;
        final TextMapPropagator propagator;
        final DoubleHistogram duration;
        final LongCounter refusals;
        final LongCounter auditFailures;

        Instruments(OpenTelemetry otel) {
            tracer = otel.getTracer("ledgergate");
            propagator = otel.getPropagators().getTextMapPropagator();
            Meter meter = otel.getMeter("ledgergate");
            // The one metric the conventions name for a server. Labels: method, tool, error type, and the client.
            duration = meter.histogramBuilder("mcp.server.operation.duration").setUnit("s")
                    .setDescription("MCP request duration as observed on the server, from receipt until the "
                            + "result is sent")
                    .setExplicitBucketBoundariesAdvice(DURATION_BUCKETS)
                    .build();
            refusals = meter.counterBuilder("ledgergate.auth.refusals").setUnit("{request}")
                    .setDescription("Requests refused for a missing, invalid or under-scoped access token, by reason")
                    .build();
            auditFailures = meter.counterBuilder("ledgergate.audit.write_failures").setUnit("{record}")
                    .setDescription("Audit records that could not be written (a payment is refused instead)")
                    .build();
        }
    }
}

package labs.ledgergate.observe;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.common.AttributesBuilder;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.context.Context;
import io.opentelemetry.context.Scope;
import io.opentelemetry.context.propagation.TextMapGetter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.ContentCachingResponseWrapper;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * One span per MCP request, the duration metric, and the audit record of every tool call.
 *
 * <p>The MCP Java SDK records no spans, so this filter makes the span the OpenTelemetry conventions for MCP ask for
 * (and the Python SDK makes): named "{method} {tool}", kind SERVER, its parent the trace context the client put in
 * the request's params._meta (traceparent, tracestate, baggage), not an HTTP header. A JSON-RPC error and a tool
 * result with isError true both mark the span as an error, with error.type set as the conventions say.
 *
 * <p>It runs after the token and scope checks and skips a request without a valid token, so a refused request has
 * no span, as on the Python track.
 */
public final class McpTelemetryFilter extends OncePerRequestFilter {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final AttributeKey<String> METHOD = AttributeKey.stringKey("mcp.method.name");
    private static final AttributeKey<String> TOOL = AttributeKey.stringKey("gen_ai.tool.name");
    private static final AttributeKey<String> ERROR_TYPE = AttributeKey.stringKey("error.type");
    private static final AttributeKey<String> CLIENT = AttributeKey.stringKey("ledgergate.client.id");

    /** Reads the trace context from params._meta, where the 2026-07-28 revision reserves traceparent for it. */
    private static final TextMapGetter<JsonNode> META = new TextMapGetter<>() {
        @Override
        public Iterable<String> keys(JsonNode meta) {
            List<String> keys = new ArrayList<>();
            meta.propertyNames().forEach(keys::add);
            return keys;
        }

        @Override
        public String get(JsonNode meta, String key) {
            JsonNode value = meta == null ? null : meta.get(key);
            return value != null && value.isString() ? value.asString() : null;
        }
    };

    private final String mcpPath;

    public McpTelemetryFilter(String mcpPath) {
        this.mcpPath = mcpPath;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        // Only a signed-in request reaches the SDK; the access check after this filter refuses any other one.
        if (!"POST".equals(request.getMethod()) || !mcpPath.equals(request.getRequestURI()) || token() == null) {
            chain.doFilter(request, response);
            return;
        }
        byte[] body = request.getInputStream().readAllBytes();   // the SDK reads it again, from the copy
        HttpServletRequest again = new Replay(request, body);
        JsonNode message;
        try {
            message = JSON.readTree(body);
        }
        catch (JacksonException e) {
            message = null;
        }
        String method = message == null ? null : message.path("method").asString(null);
        if (method == null) {   // not a request we can name: the SDK answers it
            chain.doFilter(again, response);
            return;
        }
        JsonNode params = message.path("params");
        String target = params.path("name").isString() ? params.path("name").asString() : null;
        String tool = "tools/call".equals(method) ? target : null;
        String client = signedInClient();
        Span span = startSpan(request, message, method, target, client);
        ContentCachingResponseWrapper caching = new ContentCachingResponseWrapper(response);
        long started = System.nanoTime();
        JsonNode reply = null;
        String kind = null;
        try (Scope scope = span.makeCurrent()) {
            chain.doFilter(again, caching);
            reply = replyOf(caching);
            kind = Telemetry.errorType(reply);
            markErrors(span, method, reply);
        }
        catch (IOException | ServletException | RuntimeException raised) {
            kind = raised.getClass().getSimpleName();
            span.setAttribute(ERROR_TYPE, kind);
            span.recordException(raised);
            span.setStatus(StatusCode.ERROR, String.valueOf(raised.getMessage()));
            throw raised;
        }
        finally {
            AttributesBuilder labels = Attributes.builder().put(METHOD, Telemetry.methodLabel(method))
                    .put(CLIENT, Telemetry.clientLabel(client));
            if (tool != null) {
                labels.put(TOOL, Telemetry.toolLabel(tool));
            }
            if (kind != null) {
                labels.put(ERROR_TYPE, kind);
            }
            Telemetry.duration().record((System.nanoTime() - started) / 1e9, labels.build());
            if (tool != null) {
                Audit.toolCall(who(), Telemetry.toolLabel(tool), params.get("arguments"), Audit.outcome(reply, kind),
                        span.getSpanContext());
            }
            span.end();
            caching.copyBodyToResponse();
        }
    }

    private Span startSpan(HttpServletRequest request, JsonNode message, String method, String target,
            String client) {
        JsonNode params = message.path("params");
        Context parent = Telemetry.propagator().extract(Context.root(), params.path("_meta"), META);
        var span = Telemetry.tracer().spanBuilder(target == null ? method : method + " " + target)
                .setSpanKind(SpanKind.SERVER)
                .setParent(parent)
                .setAttribute(METHOD, method);
        String version = request.getHeader("MCP-Protocol-Version");
        if (version == null) {
            version = params.path("_meta").path("io.modelcontextprotocol/protocolVersion").asString(null);
        }
        if (version != null) {
            span.setAttribute("mcp.protocol.version", version);
        }
        JsonNode id = message.get("id");
        if (id != null && !id.isNull()) {
            span.setAttribute("jsonrpc.request.id", id.isString() ? id.asString() : id.toString());
        }
        if ("tools/call".equals(method)) {
            span.setAttribute("gen_ai.operation.name", "execute_tool");
            if (target != null) {
                span.setAttribute(TOOL, target);
            }
        }
        else if ("prompts/get".equals(method) && target != null) {
            span.setAttribute("gen_ai.prompt.name", target);
        }
        if (client != null && !client.isEmpty()) {
            span.setAttribute(CLIENT, client);   // the exact client: a span may carry it, a metric label may not
        }
        return span.startSpan();
    }

    /** A JSON-RPC error, or a tool result with isError true, marks the span as an error. */
    private static void markErrors(Span span, String method, JsonNode reply) {
        if (reply == null) {
            return;
        }
        JsonNode error = reply.path("error");
        if (error.path("code").isNumber()) {
            String code = error.path("code").asString();
            span.setAttribute(ERROR_TYPE, code);
            span.setAttribute("rpc.response.status_code", code);
            span.setStatus(StatusCode.ERROR, error.path("message").asString(""));
        }
        else if ("tools/call".equals(method) && reply.path("result").path("isError").asBoolean(false)) {
            span.setAttribute(ERROR_TYPE, "tool_error");
            span.setStatus(StatusCode.ERROR);
        }
    }

    /** The JSON-RPC response: the body, or the last data line of an event stream. */
    private static JsonNode replyOf(ContentCachingResponseWrapper response) {
        String text = new String(response.getContentAsByteArray(), StandardCharsets.UTF_8).strip();
        if (text.isEmpty()) {
            return null;
        }
        if (!text.startsWith("{")) {
            String last = null;
            for (String line : text.split("\n")) {
                if (line.startsWith("data:")) {
                    last = line.substring(5).strip();
                }
            }
            text = last;
        }
        try {
            return text == null ? null : JSON.readTree(text);
        }
        catch (JacksonException e) {
            return null;
        }
    }

    private static JwtAuthenticationToken token() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return auth instanceof JwtAuthenticationToken token ? token : null;
    }

    private static String signedInClient() {
        JwtAuthenticationToken token = token();
        return token == null ? null : token.getToken().getClaimAsString("azp");
    }

    /** Who made the call, from the access token. */
    public static Audit.Who who() {
        JwtAuthenticationToken token = token();
        if (token == null) {
            return Audit.Who.NOBODY;
        }
        var jwt = token.getToken();
        return new Audit.Who(jwt.getSubject(), jwt.getClaimAsString("azp"), jwt.getClaimAsString("customer_id"));
    }

    /** A request whose body can be read a second time. */
    private static final class Replay extends HttpServletRequestWrapper {
        private final byte[] body;

        Replay(HttpServletRequest request, byte[] body) {
            super(request);
            this.body = body;
        }

        @Override
        public ServletInputStream getInputStream() {
            ByteArrayInputStream in = new ByteArrayInputStream(body);
            return new ServletInputStream() {
                @Override public int read() { return in.read(); }
                @Override public int read(byte[] b, int off, int len) { return in.read(b, off, len); }
                @Override public boolean isFinished() { return in.available() == 0; }
                @Override public boolean isReady() { return true; }
                @Override public void setReadListener(ReadListener listener) { }
            };
        }
    }
}

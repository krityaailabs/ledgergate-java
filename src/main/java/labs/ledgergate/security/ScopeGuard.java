package labs.ledgergate.security;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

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
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import labs.ledgergate.observe.Audit;
import labs.ledgergate.observe.JsonLogFormatter;
import labs.ledgergate.observe.Telemetry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;

/**
 * The scope check: a valid token is not enough for every tool. On a tools/call, the tool's name decides which
 * scope the token must carry. If one is missing the answer is 403 with a challenge that names the scopes the call
 * needs, so the client can ask the user for more (RFC 6750 3.1; MCP authorization, "Runtime insufficient scope").
 * It runs after the token check and checks every request, the retry of a confirmation included.
 */
final class ScopeGuard extends OncePerRequestFilter {

    private static final Logger LOG = LoggerFactory.getLogger("ledgergate.auth");

    private static final JsonMapper JSON = JsonMapper.builder().build();
    /** The protocol versions LedgerGate speaks (Section 1). */
    static final List<String> SUPPORTED = List.of("2026-07-28");
    private final String mcpPath;
    private final String metadataUrl;

    ScopeGuard(String mcpPath, String metadataUrl) {
        this.mcpPath = mcpPath;
        this.metadataUrl = metadataUrl;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (!"POST".equals(request.getMethod()) || !mcpPath.equals(request.getRequestURI())
                || !(auth instanceof JwtAuthenticationToken token)) {
            chain.doFilter(request, response);
            return;
        }
        byte[] body = request.getInputStream().readAllBytes();   // the SDK reads it again, from the copy
        HttpServletRequest again = new Replay(request, body);
        String legacy = initializeVersion(body);
        if (legacy != null) {
            refuseHandshake(response, body, legacy);
            return;
        }
        // The version first, as on the Python track: an unsupported revision is told so (-32022) before any other
        // header check (-32020) or scope check, so its client learns what to speak.
        String version = request.getHeader("MCP-Protocol-Version");
        if (version != null && !SUPPORTED.contains(version)) {
            refuseVersion(response, body, version);
            return;
        }
        String tool = toolCalled(body, request.getHeader("Mcp-Name"));
        if (tool != null) {
            Set<String> granted = scopesOf(token.getToken().getClaimAsString("scope"));
            List<String> missing = ToolScopes.needed(tool).stream().filter(s -> !granted.contains(s)).toList();
            if (!missing.isEmpty()) {
                // Section 12: counted, and written to the audit log with who asked.
                Telemetry.countRefusal("scope", HttpServletResponse.SC_FORBIDDEN);
                MDC.put(JsonLogFormatter.REFUSAL_REASON, "scope");
                try {
                    LOG.info("Refused " + Telemetry.toolLabel(tool) + ": the token lacks the scope " + missing);
                }
                finally {
                    MDC.remove(JsonLogFormatter.REFUSAL_REASON);
                }
                Audit.refused(new Audit.Who(token.getToken().getSubject(), token.getToken().getClaimAsString("azp"),
                        token.getToken().getClaimAsString("customer_id")), Telemetry.toolLabel(tool), "scope");
                refuse(response, tool, missing);
                return;
            }
        }
        chain.doFilter(again, response);
    }

    /**
     * The tool a tools/call names, or null for any other request. When the Mcp-Name header is missing or says
     * another name, the protocol checks of the SDK come first and refuse the request; we leave it to them.
     */
    private static String toolCalled(byte[] body, String header) {
        try {
            JsonNode message = JSON.readTree(body);
            JsonNode name = message.path("params").path("name");
            if ("tools/call".equals(message.path("method").asString(null)) && name.isString()
                    && name.asString().equals(header)) {
                return name.asString();
            }
        }
        catch (JacksonException e) {
            // not JSON: the SDK answers that
        }
        return null;
    }

    /**
     * Section 10.9: an old client opens with initialize, usually with none of the 2026-07-28 headers. The SDK
     * would answer that a header is missing, which tells the old client nothing it can act on. A server that
     * speaks only modern versions SHOULD name them in any error to initialize (MCP versioning, "Backward
     * Compatibility"), so this answers first. Returns the version the client asked for, or null if not initialize.
     */
    private static String initializeVersion(byte[] body) {
        try {
            JsonNode message = JSON.readTree(body);
            if ("initialize".equals(message.path("method").asString(null))) {
                return message.path("params").path("protocolVersion").asString("");
            }
        }
        catch (JacksonException e) {
            // not JSON: the SDK answers that
        }
        return null;
    }

    private static void refuseHandshake(HttpServletResponse response, byte[] body, String requested)
            throws IOException {
        JsonNode id = JSON.readTree(body).path("id");
        var error = JSON.createObjectNode()
                .put("code", -32022)
                .put("message", "Unsupported protocol version " + requested
                        + ": this server does not support the initialize handshake; supported protocol versions: "
                        + String.join(", ", SUPPORTED));
        error.putObject("data").put("requested", requested).putArray("supported").addAll(
                SUPPORTED.stream().map(v -> (JsonNode) JSON.getNodeFactory().stringNode(v)).toList());
        var reply = JSON.createObjectNode().put("jsonrpc", "2.0");
        reply.set("id", id.isMissingNode() ? JSON.getNodeFactory().nullNode() : id);
        reply.set("error", error);
        byte[] bytes = JSON.writeValueAsBytes(reply);
        response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
        response.setContentType("application/json");
        response.setContentLength(bytes.length);
        response.getOutputStream().write(bytes);
    }

    /** -32022 for a request in a revision LedgerGate does not speak, with the versions it does. Same as Python. */
    private static void refuseVersion(HttpServletResponse response, byte[] body, String requested) throws IOException {
        JsonNode id;
        try {
            id = JSON.readTree(body).path("id");
        }
        catch (JacksonException e) {
            id = JSON.getNodeFactory().nullNode();
        }
        var error = JSON.createObjectNode()
                .put("code", -32022)
                .put("message", "Unsupported protocol version " + requested);
        var data = error.putObject("data");
        data.putArray("supported").addAll(
                SUPPORTED.stream().map(v -> (JsonNode) JSON.getNodeFactory().stringNode(v)).toList());
        data.put("requested", requested);
        var reply = JSON.createObjectNode().put("jsonrpc", "2.0");
        reply.set("id", id.isMissingNode() ? JSON.getNodeFactory().nullNode() : id);
        reply.set("error", error);
        byte[] bytes = JSON.writeValueAsBytes(reply);
        response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
        response.setContentType("application/json");
        response.setContentLength(bytes.length);
        response.getOutputStream().write(bytes);
    }

    private static Set<String> scopesOf(String claim) {
        return claim == null ? Set.of() : new HashSet<>(Arrays.asList(claim.trim().split("\s+")));
    }

    private void refuse(HttpServletResponse response, String tool, List<String> missing) {
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setHeader("WWW-Authenticate", challenge(tool, missing));
        response.setContentLength(0);
    }

    /** The 403 challenge. Same bytes on both tracks. */
    String challenge(String tool, List<String> missing) {
        // The text names the tool's own scope; "ledgergate" only when that is all that is missing.
        String own = missing.stream().filter(s -> !s.equals(ToolScopes.BASE)).findFirst().orElse(ToolScopes.BASE);
        return "Bearer error=\"insufficient_scope\", scope=\"" + String.join(" ", ToolScopes.needed(tool))
                + "\", resource_metadata=\"" + metadataUrl + "\", error_description=\"This tool needs the scope "
                + own + ".\"";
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

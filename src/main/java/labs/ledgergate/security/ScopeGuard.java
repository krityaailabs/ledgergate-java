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

/**
 * The scope check: a valid token is not enough for every tool. On a tools/call, the tool's name decides which
 * scope the token must carry. If one is missing the answer is 403 with a challenge that names the scopes the call
 * needs, so the client can ask the user for more (RFC 6750 3.1; MCP authorization, "Runtime insufficient scope").
 * It runs after the token check and checks every request, the retry of a confirmation included.
 */
final class ScopeGuard extends OncePerRequestFilter {

    private static final JsonMapper JSON = JsonMapper.builder().build();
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
        String tool = toolCalled(body, request.getHeader("Mcp-Name"));
        if (tool != null) {
            Set<String> granted = scopesOf(token.getToken().getClaimAsString("scope"));
            List<String> missing = ToolScopes.needed(tool).stream().filter(s -> !granted.contains(s)).toList();
            if (!missing.isEmpty()) {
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

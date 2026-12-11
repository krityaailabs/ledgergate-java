package labs.ledgergate.security;

import io.modelcontextprotocol.common.McpTransportContext;
import org.springframework.ai.mcp.annotation.context.McpModernRequestContext;

/** The user who signed in, as the tools see it. */
public final class SignedInUser {

    /** Key in the MCP transport context; SecurityConfig puts the token's "sub" there. */
    public static final String SUBJECT = "ledgergate.subject";

    /** Key in the MCP transport context; SecurityConfig puts the token's "azp" there (the client). */
    public static final String CLIENT = "ledgergate.client";

    /** Key in the MCP transport context; the token's "customer_id", left out when the token has none. */
    public static final String CUSTOMER = "ledgergate.customer";

    /** Key in the MCP transport context; the access token itself, for the one tool that exchanges it. */
    public static final String TOKEN = "ledgergate.token";

    /** Key in the MCP transport context; the trace context of the request's span (Section 12). */
    public static final String TRACE = "ledgergate.trace";

    private SignedInUser() {
    }

    /** The "sub" of the access token on the current request, or null when the request carried no token. */
    public static String subject(McpModernRequestContext ctx) {
        McpTransportContext transport = ctx.transportContext();
        Object subject = transport != null ? transport.get(SUBJECT) : null;
        return subject instanceof String s ? s : null;
    }

    /**
     * The client the user signed in with (the token's "azp"), or null when the request carried no token.
     * Since Section 5 one user can reach LedgerGate through several clients.
     */
    public static String client(McpModernRequestContext ctx) {
        McpTransportContext transport = ctx.transportContext();
        Object client = transport != null ? transport.get(CLIENT) : null;
        return client instanceof String c ? c : null;
    }

    /** The bank customer this sign-in is linked to (the token's "customer_id"), or null when it is not linked. */
    public static String customer(McpModernRequestContext ctx) {
        McpTransportContext transport = ctx.transportContext();
        Object customer = transport != null ? transport.get(CUSTOMER) : null;
        return customer instanceof String c ? c : null;
    }

    /** The trace context of the request's span, for a tool's outbound calls and audit records. */
    public static io.opentelemetry.context.Context trace(McpModernRequestContext ctx) {
        McpTransportContext transport = ctx.transportContext();
        Object trace = transport != null ? transport.get(TRACE) : null;
        return trace instanceof io.opentelemetry.context.Context c ? c : io.opentelemetry.context.Context.current();
    }

    /** Who made the call, for the audit log. */
    public static labs.ledgergate.observe.Audit.Who who(McpModernRequestContext ctx) {
        return new labs.ledgergate.observe.Audit.Who(subject(ctx), client(ctx), customer(ctx));
    }

    /** The raw access token of the current request, for token exchange only. Never log it. */
    public static String token(McpModernRequestContext ctx) {
        McpTransportContext transport = ctx.transportContext();
        Object token = transport != null ? transport.get(TOKEN) : null;
        return token instanceof String t ? t : null;
    }
}

package labs.ledgergate.security;

import io.modelcontextprotocol.common.McpTransportContext;
import org.springframework.ai.mcp.annotation.context.McpModernRequestContext;

/** The user who signed in, as the tools see it. */
public final class SignedInUser {

    /** Key in the MCP transport context; SecurityConfig puts the token's "sub" there. */
    public static final String SUBJECT = "ledgergate.subject";

    private SignedInUser() {
    }

    /** The "sub" of the access token on the current request, or null when the request carried no token. */
    public static String subject(McpModernRequestContext ctx) {
        McpTransportContext transport = ctx.transportContext();
        Object subject = transport != null ? transport.get(SUBJECT) : null;
        return subject instanceof String s ? s : null;
    }
}

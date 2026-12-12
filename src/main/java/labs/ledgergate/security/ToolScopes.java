package labs.ledgergate.security;

import java.util.List;
import java.util.Map;

/**
 * Which OAuth scope each tool needs (Section 6). A scope is what the user let the client do; the tool decides
 * what it takes to run it. A tool that is not in the map needs only "ledgergate", as the branch tools do (the
 * same rule on the Python track).
 * No scope implies another: the spec asks servers to account for scope hierarchies, and we have none.
 */
public final class ToolScopes {

    /** What LedgerGate's metadata lists as "scopes_supported", and what the 401 challenge names. */
    public static final List<String> SUPPORTED = List.of("ledgergate", "accounts:read");

    /** The scope that puts LedgerGate in the token's audience; every protected call needs it. */
    public static final String BASE = "ledgergate";

    private static final Map<String, String> NEEDED = Map.of(
            "list_accounts", "accounts:read",
            "list_transactions", "accounts:read",
            "get_account", "accounts:read",
            "list_cards", "accounts:read",
            "read_payment_request", "accounts:read",     // Section 8: it fetches a link for a signed-in customer
            "get_statement", "accounts:read",            // release 1.0: a customer's statement is account data
            "make_payment", "payments:write");

    private ToolScopes() {
    }

    /** All the scopes a call of this tool needs, "ledgergate" first; just that one for a tool not in the map. */
    public static List<String> needed(String tool) {
        String scope = NEEDED.get(tool);
        return scope == null ? List.of(BASE) : List.of(BASE, scope);
    }
}

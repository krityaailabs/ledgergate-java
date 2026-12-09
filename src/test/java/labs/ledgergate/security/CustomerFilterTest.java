package labs.ledgergate.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.net.http.HttpResponse;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** Per-customer data (6.6): the customer is the token's customer_id claim, never an argument. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class CustomerFilterTest {

    private static final String READ = "ledgergate accounts:read";
    private static final String PAYER = "ledgergate accounts:read payments:write";
    private static final String UNKNOWN_CUSTOMER = "Unknown customer 'C-1001'. Customer ids look like C-1001.";

    @LocalServerPort
    private int port;

    @DynamicPropertySource
    static void keys(DynamicPropertyRegistry registry) {
        registry.add("ledgergate.auth.issuer", () -> TestTokens.ISSUER);
        registry.add("ledgergate.auth.resource", () -> TestTokens.RESOURCE);
        registry.add("ledgergate.auth.jwks-url", TestTokens::publishKeys);
    }

    private String error(String tool, String arguments, Map<String, Object> claims) {
        HttpResponse<String> reply = McpCalls.call(port, tool, arguments, claims);
        assertEquals(200, reply.statusCode(), reply.body());
        return McpCalls.toolError(reply);
    }

    @Test
    void anotherCustomersIdIsAnsweredAsAnUnknownOne() {
        assertEquals(UNKNOWN_CUSTOMER, error("list_accounts", "{\"customer_id\":\"C-1001\"}", McpCalls.claims(READ)));
    }

    @Test
    void aCustomerSeesTheirOwnAccounts() {
        assertNull(error("list_accounts", "{\"customer_id\":\"C-1004\"}", McpCalls.claims(READ)));
    }

    @Test
    void anotherCustomersAccountIsAnsweredAsAnUnknownOne() {
        assertEquals("Unknown account 'A-2001'. Call list_accounts with the customer id to see their accounts.",
                error("get_account", "{\"account_id\":\"A-2001\"}", McpCalls.claims(READ)));
        assertNull(error("get_account", "{\"account_id\":\"A-2006\"}", McpCalls.claims(READ)));
    }

    @Test
    void anotherCustomersTransactionsAreAnsweredAsAnUnknownAccount() {
        assertEquals("Unknown account 'A-2001'. Call list_accounts with the customer id to see their accounts.",
                error("list_transactions", "{\"account_id\":\"A-2001\"}", McpCalls.claims(READ)));
        assertNull(error("list_transactions", "{\"account_id\":\"A-2006\"}", McpCalls.claims(READ)));
    }

    @Test
    void aSignInWithoutACustomerIsRefused() {
        Map<String, Object> noCustomer = new java.util.HashMap<>(McpCalls.claims(READ));
        noCustomer.put("customer_id", null);
        assertEquals("This sign-in is not linked to a bank customer.",
                error("list_accounts", "{\"customer_id\":\"C-1004\"}", noCustomer));
    }

    @Test
    void aPaymentNamesTheCallersCustomerAndTheirOwnAccount() {
        String other = "{\"customer_id\":\"C-1001\",\"from_account_id\":\"A-2001\",\"to_account_id\":\"A-2002\","
                + "\"amount\":\"1.00\",\"reference\":\"x\",\"idempotency_key\":\"filter-test-1\"}";
        assertEquals(UNKNOWN_CUSTOMER, error("make_payment", other, McpCalls.claims(PAYER)));
        String theirs = "{\"customer_id\":\"C-1004\",\"from_account_id\":\"A-2001\",\"to_account_id\":\"A-2007\","
                + "\"amount\":\"1.00\",\"reference\":\"x\",\"idempotency_key\":\"filter-test-2\"}";
        assertEquals("Account 'A-2001' does not belong to customer 'C-1004'.",
                error("make_payment", theirs, McpCalls.claims(PAYER)));
    }
}

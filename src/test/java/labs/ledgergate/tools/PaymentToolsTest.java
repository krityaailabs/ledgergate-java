package labs.ledgergate.tools;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.LinkedHashMap;
import java.util.Map;

import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.modern.McpException;
import io.modelcontextprotocol.modern.McpSchema.CallToolOutcome;
import io.modelcontextprotocol.modern.McpSchema.ClientCapabilities;
import io.modelcontextprotocol.modern.McpSchema.ElicitResult;
import io.modelcontextprotocol.modern.McpSchema.ErrorCodes;
import io.modelcontextprotocol.modern.McpSchema.Implementation;
import io.modelcontextprotocol.modern.McpSchema.InputRequiredResult;
import io.modelcontextprotocol.modern.server.McpRequestContext;
import org.junit.jupiter.api.Test;
import org.springframework.ai.mcp.annotation.context.McpModernRequestContext;

import labs.ledgergate.bank.BankData;
import labs.ledgergate.bank.Ledger;
import labs.ledgergate.security.SignedInUser;

/**
 * Our own checks on the payment state and the idempotency records. The Java SDK binds no arguments into
 * its sealed state, so these checks are all that stands between a confirmation and a different payment.
 */
class PaymentToolsTest {

    static final String DARA = "0d000000-0000-4000-8000-000000001004";   // the signed-in user: the token's "sub"
    static final String ADA = "0d000000-0000-4000-8000-000000001001";
    static final String LAB_CLIENT = "ledgergate-lab";   // the client she signed in with: the token's "azp"

    private static Map<String, String> args(String customer, String amount) {
        Map<String, String> args = new LinkedHashMap<>();
        args.put("customer_id", customer);
        args.put("from_account_id", "A-2006");
        args.put("to_account_id", "A-2007");
        args.put("amount", amount);
        args.put("reference", "Unit test");
        args.put("idempotency_key", "unit-test-key");
        return args;
    }

    private static String state(String kind, String caller, String digest) {
        return state(kind, caller, LAB_CLIENT, digest);
    }

    private static String state(String kind, String caller, String client, String digest) {
        return "{\"kind\":\"" + kind + "\",\"nonce\":\"abc\",\"caller\":\"" + caller + "\",\"client\":\"" + client
                + "\",\"digest\":\"" + digest + "\"}";
    }

    private static void refused(String raw, Map<String, String> args, String digest) {
        McpException e = assertThrows(McpException.class, () -> PaymentTools.readState(raw, digest, DARA, LAB_CLIENT));
        assertEquals(ErrorCodes.INVALID_PARAMS, e.error().code());
        assertEquals("Invalid or expired requestState", e.error().message());
    }

    @Test
    void aStateForThisCallerAndRequestIsAccepted() {
        Map<String, String> a = args("C-1004", "1.00");
        String digest = PaymentTools.requestDigest(a);
        assertEquals("abc", PaymentTools.readState(state("payment", DARA, digest), digest, DARA, LAB_CLIENT));
    }

    @Test
    void aStateForAnotherRequestIsRefused() {
        Map<String, String> a = args("C-1004", "2.00");
        String other = PaymentTools.requestDigest(args("C-1004", "1.00"));
        refused(state("payment", DARA, other), a, PaymentTools.requestDigest(a));
    }

    @Test
    void aStateForAnotherCallerIsRefused() {
        Map<String, String> a = args("C-1004", "1.00");
        String digest = PaymentTools.requestDigest(a);
        refused(state("payment", ADA, digest), a, digest);       // confirmed by another signed-in user
        refused(state("payment", "C-1004", digest), a, digest);  // the Section 3 stand-in is not a user
    }

    @Test
    void aStateAskedForThroughAnotherClientIsRefused() {
        Map<String, String> a = args("C-1004", "1.00");
        String digest = PaymentTools.requestDigest(a);
        refused(state("payment", DARA, "http://client-site/budget-helper.json", digest), a, digest);
        // A Section 4 state, which names no client.
        refused("{\"kind\":\"payment\",\"nonce\":\"abc\",\"caller\":\"" + DARA + "\",\"digest\":\"" + digest + "\"}",
                a, digest);
    }

    @Test
    void aStateOfAnotherKindIsRefused() {
        Map<String, String> a = args("C-1004", "1.00");
        String digest = PaymentTools.requestDigest(a);
        refused(state("appointment", DARA, digest), a, digest);
        refused("not json", a, digest);
        refused(null, a, digest);
    }

    // --- idempotency records (review M1) ---------------------------------------------------

    private final BankData bank = new BankData();
    private final PaymentTools tools = new PaymentTools(bank, new Ledger(bank));

    private CallToolOutcome pay(String customer, String from, String to, String amount, String key,
            Map<String, Object> answers, String state) {
        return tools.makePayment(new TestContext(answers, state, customer), customer, from, to, amount, "Unit test", key);
    }

    private static String stateOf(CallToolOutcome outcome) {
        return assertInstanceOf(InputRequiredResult.class, outcome).requestState();
    }

    private static Map<String, Object> answer(ElicitResult result) {
        return Map.of("confirm", result);
    }

    @Test
    void aDeclineWithAKeyUsedForAnotherPaymentIsRefused() {
        String first = stateOf(pay("C-1004", "A-2006", "A-2007", "3.00", "unit-key-m1a", Map.of(), null));
        String second = stateOf(pay("C-1004", "A-2006", "A-2007", "4.00", "unit-key-m1a", Map.of(), null));
        pay("C-1004", "A-2006", "A-2007", "3.00", "unit-key-m1a",
                answer(ElicitResult.accept(Map.of("confirm", true))), first);
        // Not the other payment's "completed" result: a tool error the model can act on.
        RecoverableToolError e = assertThrows(RecoverableToolError.class, () -> pay("C-1004", "A-2006", "A-2007",
                "4.00", "unit-key-m1a", answer(ElicitResult.decline()), second));
        assertEquals("This idempotency key was already used for a different payment.", e.getMessage());
    }

    @Test
    void anotherCustomersKeyIsADifferentKey() {
        String state = stateOf(pay("C-1004", "A-2006", "A-2007", "5.00", "unit-key-m1b", Map.of(), null));
        pay("C-1004", "A-2006", "A-2007", "5.00", "unit-key-m1b",
                answer(ElicitResult.accept(Map.of("confirm", true))), state);
        // C-1001 uses the same key for its own payment: it is asked to confirm, and sees nothing of C-1004's.
        assertInstanceOf(InputRequiredResult.class,
                pay("C-1001", "A-2001", "A-2002", "5.00", "unit-key-m1b", Map.of(), null));
    }

    /** 12.3: the audit record comes before the money moves; when it cannot be written, the payment does not happen. */
    @Test
    void noAuditRecordNoPayment(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) {
        String before = bank.account("A-2006").balance();
        String state = stateOf(pay("C-1004", "A-2006", "A-2007", "1.00", "audit-test-0001", Map.of(), null));
        String saved = System.getProperty("ledgergate.audit.file");
        System.setProperty("ledgergate.audit.file", dir.toString());   // a folder: no record can be appended to it
        try {
            RecoverableToolError e = assertThrows(RecoverableToolError.class, () -> pay("C-1004", "A-2006", "A-2007",
                    "1.00", "audit-test-0001", answer(ElicitResult.accept(Map.of("confirm", true))), state));
            assertEquals(PaymentTools.NOT_RECORDED, e.getMessage());
        }
        finally {
            System.setProperty("ledgergate.audit.file", saved);
        }
        assertEquals(before, bank.account("A-2006").balance());
    }

    /** The request context of a client that can show forms: its answers and the state. */
    private record TestContext(Map<String, Object> inputResponses, String requestState, String customer)
            implements McpModernRequestContext {

        @Override
        public McpRequestContext context() {
            return null;
        }

        @Override
        public String protocolVersion() {
            return "2026-07-28";
        }

        @Override
        public ClientCapabilities clientCapabilities() {
            return ClientCapabilities.builder()
                    .elicitation(new ClientCapabilities.Elicitation(new ClientCapabilities.Elicitation.Form(), null))
                    .build();
        }

        @Override
        public Implementation clientInfo() {
            return null;
        }

        @Override
        public Map<String, Object> requestMeta() {
            return Map.of();
        }

        @Override
        public McpTransportContext transportContext() {
            // A user signed in, through the lab client, as the customer the test names.
            return McpTransportContext.create(Map.of(SignedInUser.SUBJECT, DARA, SignedInUser.CLIENT, LAB_CLIENT,
                    SignedInUser.CUSTOMER, customer));
        }

        @Override
        public Object progressToken() {
            return null;
        }

        @Override
        public boolean isRetry() {
            return !inputResponses.isEmpty() || requestState != null;
        }

        @Override
        public <T> T inputResponse(String key, Class<T> type) {
            return type.cast(inputResponses.get(key));
        }
    }
}

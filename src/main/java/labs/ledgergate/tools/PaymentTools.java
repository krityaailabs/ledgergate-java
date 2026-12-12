package labs.ledgergate.tools;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;

import io.modelcontextprotocol.modern.McpException;
import io.modelcontextprotocol.modern.McpSchema.CallToolOutcome;
import io.modelcontextprotocol.modern.McpSchema.CallToolResult;
import io.modelcontextprotocol.modern.McpSchema.ClientCapabilities;
import io.modelcontextprotocol.modern.McpSchema.ElicitFormRequest;
import io.modelcontextprotocol.modern.McpSchema.ElicitResult;
import io.modelcontextprotocol.modern.McpSchema.ErrorCodes;
import io.modelcontextprotocol.modern.McpSchema.InputRequiredResult;
import org.springframework.ai.mcp.annotation.McpTool;
import org.springframework.ai.mcp.annotation.McpToolParam;
import org.springframework.ai.mcp.annotation.context.McpModernRequestContext;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import labs.ledgergate.bank.Account;
import labs.ledgergate.bank.BankData;
import labs.ledgergate.bank.Ledger;
import labs.ledgergate.bank.Payment;
import labs.ledgergate.observe.Audit;
import labs.ledgergate.security.SignedInUser;
import labs.ledgergate.validation.Reference;

/**
 * Payment tools: move money from one of the signed-in customer's accounts to another account.
 * customer_id is the payer; the caller is the signed-in user (the access token's "sub").
 */
@Component
public class PaymentTools {

    static final String NOT_THEIRS = "Account '%s' does not belong to customer '%s'.";
    static final String SAME_ACCOUNT = "The two accounts must be different.";
    static final String FROZEN = "Account '%s' is frozen and accepts no payments.";
    static final String BAD_AMOUNT = "amount must be a positive decimal with two places, for example 25.00.";
    static final String BAD_REFERENCE = "reference must be 1 to 40 characters.";
    static final String BAD_KEY = "idempotency_key must be 8 to 64 letters, digits or dashes.";
    static final String CURRENCY = "Both accounts must use the same currency.";
    static final String NOT_ENOUGH = "Not enough money in '%s': balance %s, payment %s.";
    static final String KEY_REUSED = "This idempotency key was already used for a different payment.";
    static final String NOT_RECORDED = "The payment was not made: it could not be recorded. Try again later.";

    private static final Pattern AMOUNT = Pattern.compile("[0-9]+\\.[0-9]{2}");   // ASCII digits only
    private static final Pattern KEY = Pattern.compile("[A-Za-z0-9-]{8,64}");
    // The same text the SDKs use, so a caller learns nothing about which check failed.
    static final String INVALID_STATE = "Invalid or expired requestState";
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final SecureRandom RANDOM = new SecureRandom();

    /** What a key was used for: the request digest and the result. */
    private record Done(String digest, Payment result) {
    }

    /** Keys belong to a customer: another customer's key is a different key. */
    private record Slot(String customerId, String idempotencyKey) {
    }

    // (customer_id, idempotency_key) -> (request digest, result). In this process only (one copy).
    private final Map<Slot, Done> done = new HashMap<>();
    // Nonces of confirmations already answered (one copy only).
    private final Set<String> used = new HashSet<>();
    // Held from the lookup to the stored result: two calls with one key cannot both pay.
    private final Object doneLock = new Object();

    private final BankData bank;
    private final Ledger ledger;

    public PaymentTools(BankData bank, Ledger ledger) {
        this.bank = bank;
        this.ledger = ledger;
    }

    @McpTool(name = "make_payment",
            title = "Make a payment",
            description = "Move money from one of the customer's accounts to another account, after the user "
                    + "confirms. Use it only when the customer has asked to pay. Pass the same idempotency_key "
                    + "when you retry the same payment, and it is made once.",
            // The method answers Payment or input-required, so Spring AI makes no output schema from its
            // return type; PaymentOutputSchema adds the schema of Payment.
            // Hints for the client, not guarantees: money leaving an account cannot be undone (destructive),
            // and the same idempotency_key makes the same payment once (idempotent).
            annotations = @McpTool.McpAnnotations(title = "Make a payment",
                    readOnlyHint = false, destructiveHint = true,
                    idempotentHint = true, openWorldHint = false))
    public CallToolOutcome makePayment(McpModernRequestContext ctx,
            @McpToolParam(description = "The customer making the payment, for example C-1004", required = true)
            String customer_id,
            @McpToolParam(description = "Account the money leaves; it must be the customer's", required = true)
            String from_account_id,
            @McpToolParam(description = "Account the money arrives in", required = true) String to_account_id,
            @McpToolParam(description = "Decimal string with two places, for example 25.00", required = true)
            String amount,
            @McpToolParam(description = "Reference the customer sees: 1 to 40 letters, digits, spaces or . , ' / & ( ) -",
                    required = true)
            String reference,
            @McpToolParam(description = "Unique per payment, 8 to 64 letters, digits or dashes; "
                    + "reuse it to retry safely", required = true) String idempotency_key) {
        Map<String, String> args = new LinkedHashMap<>();
        args.put("customer_id", customer_id);
        args.put("from_account_id", from_account_id);
        args.put("to_account_id", to_account_id);
        args.put("amount", amount);
        args.put("reference", reference);
        args.put("idempotency_key", idempotency_key);
        String digest = requestDigest(args);
        String caller = SignedInUser.subject(ctx);   // who signed in: the "sub" of the access token
        String client = SignedInUser.client(ctx);    // and through which client: its "azp"
        if (caller == null || client == null) {   // cannot happen over HTTP: /mcp refuses a request without a token
            throw new McpException(ErrorCodes.INVALID_REQUEST, "make_payment needs a signed-in user");
        }
        Map<String, Object> answers = ctx.inputResponses();
        if (answers == null || answers.isEmpty()) {   // none, or empty: round one on both tracks, never a "no"
            // The customer is the signed-in one; another customer's id is answered as an unknown one.
            if (!customer_id.equals(AccountTools.ownCustomer(ctx))) {
                throw new RecoverableToolError(AccountTools.UNKNOWN_CUSTOMER.formatted(customer_id));
            }
            // Round one, or a client asking again after a lost reply: the idempotency key answers.
            Payment earlier = earlierResult(args, digest);
            if (earlier != null) {
                return result(earlier);
            }
            checkPayment(args);
            checkKeyUnused(args);
            requireFormElicitation(ctx);
            return askToConfirm(args, digest, caller, client);
        }
        // Round two: the answer is only as good as the state it came with.
        String nonce = readState(ctx.requestState(), digest, caller, client);
        synchronized (doneLock) {   // a confirmation is single-use
            if (!used.add(nonce)) {
                throw McpException.invalidParams(INVALID_STATE);
            }
        }
        ElicitResult answer = ctx.inputResponse("confirm", ElicitResult.class);
        boolean confirmed = answer != null && answer.action() == ElicitResult.Action.ACCEPT
                && answer.content() != null && Boolean.TRUE.equals(answer.content().get("confirm"));
        synchronized (doneLock) {
            Payment earlier = earlierResult(args, digest);
            if (earlier != null) {
                return result(earlier);
            }
            if (!confirmed) {
                return result(remember(args, digest, new Payment(null, "cancelled", from_account_id,
                        to_account_id, amount, bank.account(from_account_id).currency(), reference, null)));
            }
            return result(execute(args, digest, SignedInUser.who(ctx),
                    io.opentelemetry.api.trace.Span.fromContext(SignedInUser.trace(ctx)).getSpanContext()));
        }
    }

    /** Refuse to ask the user anything unless the client said it can show a form (-32021). */
    private static void requireFormElicitation(McpModernRequestContext ctx) {
        ClientCapabilities declared = ctx.clientCapabilities();
        if (declared == null || !declared.supportsElicitationForm()) {
            throw McpException.missingClientCapability(ClientCapabilities.builder()
                    .elicitation(new ClientCapabilities.Elicitation(new ClientCapabilities.Elicitation.Form(), null))
                    .build());
        }
    }

    /**
     * Round one: the question for the user, and a state that names the caller, the client the user answers in,
     * and this exact request.
     */
    private CallToolOutcome askToConfirm(Map<String, String> args, String digest, String caller, String client) {
        String currency = bank.account(args.get("from_account_id")).currency();
        // checkPayment ran first: a reference holds no double quote, so the quotes below cannot be broken out of.
        String message = "Pay " + args.get("amount") + " " + currency + " from " + args.get("from_account_id")
                + " to " + args.get("to_account_id") + ", reference \"" + args.get("reference") + "\"?";
        Map<String, Object> schema = Map.of(
                "type", "object",
                "properties", Map.of("confirm", Map.of("type", "boolean", "title", "Confirm the payment")),
                "required", List.of("confirm"));
        Map<String, String> state = new LinkedHashMap<>();
        state.put("kind", "payment");
        state.put("nonce", newNonce());
        state.put("caller", caller);
        state.put("client", client);
        state.put("digest", digest);
        // The SDK seals this (integrity, and the 120-second expiry); we check what it says on the retry.
        return InputRequiredResult.builder()
                .elicit("confirm", ElicitFormRequest.builder(message, schema).build())
                .requestState(JSON.writeValueAsString(state))
                .build();
    }

    /**
     * Round two: the state must be ours, for this caller, through the same client, and this exact request.
     * Returns its nonce.
     */
    static String readState(String raw, String digest, String caller, String client) {
        boolean ok;
        JsonNode state = null;
        try {
            state = JSON.readTree(raw == null ? "" : raw);
            ok = state != null && state.isObject()
                    && "payment".equals(text(state, "kind"))
                    && caller.equals(text(state, "caller"))
                    && client.equals(text(state, "client"))
                    && digest.equals(text(state, "digest"))
                    && text(state, "nonce") != null;
        }
        catch (JacksonException e) {
            ok = false;
        }
        if (!ok) {
            throw McpException.invalidParams(INVALID_STATE);
        }
        return text(state, "nonce");
    }

    /** A string field, or null when it is missing or not a string. */
    private static String text(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value != null && value.isString() ? value.asString() : null;
    }

    private static String newNonce() {
        byte[] bytes = new byte[16];
        RANDOM.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }

    /** A payment as a tool result; the SDK checks it against the output schema and adds the text copy. */
    private static CallToolResult result(Payment payment) {
        return CallToolResult.builder().structuredContent(JSON.convertValue(payment, Map.class)).build();
    }

    /** SHA-256 of the tool name and every argument except the idempotency key, as canonical JSON. */
    public static String requestDigest(Map<String, String> args) {
        Map<String, String> body = new TreeMap<>(args);
        body.remove("idempotency_key");
        StringBuilder text = new StringBuilder("{\"arguments\":{");
        String comma = "";
        for (Map.Entry<String, String> e : body.entrySet()) {
            text.append(comma).append(jsonString(e.getKey())).append(':').append(jsonString(e.getValue()));
            comma = ",";
        }
        text.append("},\"tool\":\"make_payment\"}");
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(text.toString().getBytes(StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(hash);
        }
        catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * A JSON string written exactly as Python's json.dumps writes it (ASCII only, \\uXXXX escapes), so both
     * tracks compute the same digest for the same request.
     */
    private static String jsonString(String value) {
        if (value == null) {
            return "null";
        }
        StringBuilder out = new StringBuilder("\"");
        for (char c : value.toCharArray()) {
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                default -> {
                    if (c < 0x20 || c > 0x7e) {
                        out.append(String.format("\\u%04x", (int) c));
                    }
                    else {
                        out.append(c);
                    }
                }
            }
        }
        return out.append('"').toString();
    }

    /** Every check that needs no confirmation. Returns the amount, or throws a tool error. */
    BigDecimal checkPayment(Map<String, String> args) {
        String customer = args.get("customer_id");
        String src = args.get("from_account_id");
        String dst = args.get("to_account_id");
        if (!bank.hasCustomer(customer)) {
            throw new RecoverableToolError(AccountTools.UNKNOWN_CUSTOMER.formatted(customer));
        }
        for (String accountId : new String[] {src, dst}) {
            if (bank.account(accountId) == null) {
                throw new RecoverableToolError(AccountTools.UNKNOWN_ACCOUNT.formatted(accountId));
            }
        }
        Account from = bank.account(src);
        Account to = bank.account(dst);
        if (!from.customerId().equals(customer)) {
            throw new RecoverableToolError(NOT_THEIRS.formatted(src, customer));
        }
        if (src.equals(dst)) {
            throw new RecoverableToolError(SAME_ACCOUNT);
        }
        for (Account acc : new Account[] {from, to}) {
            if (acc.status().equals("frozen")) {
                throw new RecoverableToolError(FROZEN.formatted(acc.accountId()));
            }
        }
        String amount = args.get("amount");
        if (!AMOUNT.matcher(amount).matches() || new BigDecimal(amount).signum() <= 0) {
            throw new RecoverableToolError(BAD_AMOUNT);
        }
        String reference = args.get("reference");
        int length = reference.codePointCount(0, reference.length());   // characters, as Python counts them
        if (length < 1 || length > 40) {
            throw new RecoverableToolError(BAD_REFERENCE);
        }
        // A reference lands in the payee's history, where their assistant's model reads it (lecture 8.3).
        String problem = Reference.problem(reference);
        if (problem != null) {
            throw new RecoverableToolError(problem);
        }
        if (!KEY.matcher(args.get("idempotency_key")).matches()) {
            throw new RecoverableToolError(BAD_KEY);
        }
        if (!from.currency().equals(to.currency())) {
            throw new RecoverableToolError(CURRENCY);
        }
        BigDecimal value = new BigDecimal(amount);
        if (new BigDecimal(from.balance()).compareTo(value) < 0) {
            throw new RecoverableToolError(NOT_ENOUGH.formatted(src, from.balance(), amount));
        }
        return value;
    }

    /** The stored result if this exact payment was made before with this key; otherwise null. */
    Payment earlierResult(Map<String, String> args, String digest) {
        synchronized (doneLock) {
            Done seen = done.get(slot(args));
            return seen != null && seen.digest().equals(digest) ? seen.result() : null;
        }
    }

    /** After every other check: a key already used for a different payment is refused. */
    void checkKeyUnused(Map<String, String> args) {
        synchronized (doneLock) {
            if (done.containsKey(slot(args))) {
                throw new RecoverableToolError(KEY_REUSED);
            }
        }
    }

    /** Store the result under its key. A key that already holds a different payment is refused. */
    Payment remember(Map<String, String> args, String digest, Payment result) {
        synchronized (doneLock) {
            Done seen = done.computeIfAbsent(slot(args), k -> new Done(digest, result));
            if (!seen.digest().equals(digest)) {
                throw new RecoverableToolError(KEY_REUSED);
            }
            return seen.result();
        }
    }

    private static Slot slot(Map<String, String> args) {
        return new Slot(args.get("customer_id"), args.get("idempotency_key"));
    }

    Payment execute(Map<String, String> args, String digest, Audit.Who who,
            io.opentelemetry.api.trace.SpanContext trace) {
        BigDecimal amount = checkPayment(args);   // checked again: balances may have changed meanwhile
        checkKeyUnused(args);
        // Section 12.3: the audit record comes before the money moves. No record, no payment.
        try {
            Audit.paymentAuthorised(who, args, trace);
        }
        catch (Audit.Unavailable e) {
            throw new RecoverableToolError(NOT_RECORDED);
        }
        Ledger.Posted posted = ledger.postPayment(args.get("from_account_id"), args.get("to_account_id"), amount,
                args.get("reference"));
        return remember(args, digest, new Payment(posted.paymentId(), "completed", args.get("from_account_id"),
                args.get("to_account_id"), args.get("amount"), bank.account(args.get("from_account_id")).currency(),
                args.get("reference"), posted.balanceAfter()));
    }
}

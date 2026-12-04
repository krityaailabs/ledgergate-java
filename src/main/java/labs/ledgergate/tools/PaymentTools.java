package labs.ledgergate.tools;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

import org.springframework.ai.mcp.annotation.McpTool;
import org.springframework.ai.mcp.annotation.McpToolParam;
import org.springframework.stereotype.Component;

import labs.ledgergate.bank.Account;
import labs.ledgergate.bank.BankData;
import labs.ledgergate.bank.Ledger;
import labs.ledgergate.bank.Payment;

/**
 * Payment tools: move money between two accounts of the same customer.
 * customer_id is the payer. Until sign-in exists (Section 4) it stands in for the signed-in user.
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

    private static final Pattern AMOUNT = Pattern.compile("[0-9]+\\.[0-9]{2}");   // ASCII digits only
    private static final Pattern KEY = Pattern.compile("[A-Za-z0-9-]{8,64}");

    /** What a key was used for: the request digest and the result. */
    private record Done(String digest, Payment result) {
    }

    /** Keys belong to a customer: another customer's key is a different key. */
    private record Slot(String customerId, String idempotencyKey) {
    }

    // (customer_id, idempotency_key) -> (request digest, result). In this process only (one copy).
    private final Map<Slot, Done> done = new HashMap<>();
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
            description = "Move money from one of the customer's accounts to another account. "
                    + "Use it only when the customer has asked to pay. Pass the same idempotency_key when you "
                    + "retry the same payment, and it is made once.",
            generateOutputSchema = true,
            // Hints for the client, not guarantees: money leaving an account cannot be undone (destructive),
            // and the same idempotency_key makes the same payment once (idempotent).
            annotations = @McpTool.McpAnnotations(title = "Make a payment",
                    readOnlyHint = false, destructiveHint = true,
                    idempotentHint = true, openWorldHint = false))
    public Payment makePayment(
            @McpToolParam(description = "The customer making the payment, for example C-1004", required = true)
            String customer_id,
            @McpToolParam(description = "Account the money leaves; it must be the customer's", required = true)
            String from_account_id,
            @McpToolParam(description = "Account the money arrives in", required = true) String to_account_id,
            @McpToolParam(description = "Decimal string with two places, for example 25.00", required = true)
            String amount,
            @McpToolParam(description = "Reference the customer sees, 1 to 40 characters", required = true)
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
        synchronized (doneLock) {
            Payment earlier = earlierResult(args, digest);
            if (earlier != null) {
                return earlier;
            }
            return execute(args, digest);
        }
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

    Payment execute(Map<String, String> args, String digest) {
        BigDecimal amount = checkPayment(args);   // checked again: balances may have changed meanwhile
        checkKeyUnused(args);
        Ledger.Posted posted = ledger.postPayment(args.get("from_account_id"), args.get("to_account_id"), amount,
                args.get("reference"));
        return remember(args, digest, new Payment(posted.paymentId(), "completed", args.get("from_account_id"),
                args.get("to_account_id"), args.get("amount"), bank.account(args.get("from_account_id")).currency(),
                args.get("reference"), posted.balanceAfter()));
    }
}

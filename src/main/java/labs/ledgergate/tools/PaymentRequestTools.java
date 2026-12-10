package labs.ledgergate.tools;

import java.util.Arrays;
import java.util.Comparator;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

import org.springframework.ai.mcp.annotation.McpTool;
import org.springframework.ai.mcp.annotation.McpToolParam;
import org.springframework.ai.mcp.annotation.context.McpModernRequestContext;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

import labs.ledgergate.bank.PaymentRequest;
import labs.ledgergate.outbound.PaymentRequestFetcher;
import labs.ledgergate.validation.Reference;

/**
 * Payment requests from a link (lecture 8.7): the first LedgerGate tool that reaches outside the bank.
 *
 * The link is fetched under the rules in PaymentRequestFetcher. What comes back was written by someone outside
 * the bank, so every field is checked like tool input before the model sees it.
 */
@Component
public class PaymentRequestTools {

    static final String NOT_VALID = "The payment request is not valid: %s.";

    private static final Map<String, Pattern> FIELDS = Map.of(
            "merchant", Pattern.compile("[A-Za-z0-9 .,'&()-]{1,60}"),
            "payee_account_id", Pattern.compile("A-[0-9]{4}"),
            "amount", Pattern.compile("[0-9]{1,7}\\.[0-9]{2}"),
            "currency", Pattern.compile("[A-Z]{3}"),
            "due_on", Pattern.compile("20[0-9]{2}-[01][0-9]-[0-3][0-9]"));

    /** Python sorts names by code point; so do we. */
    private static final Comparator<String> BY_CODE_POINT =
            (a, b) -> Arrays.compare(a.codePoints().toArray(), b.codePoints().toArray());

    private final PaymentRequestFetcher fetcher;

    public PaymentRequestTools(PaymentRequestFetcher fetcher) {
        this.fetcher = fetcher;
    }

    // Read-only, but open world: it reaches a site outside the bank (lecture 3.5's hints).
    @McpTool(name = "read_payment_request",
            title = "Read a payment request",
            description = "Read a shop's payment request from its link: who asks to be paid, how much, into which "
                    + "account. Use it when the customer has a payment request link, for example from an invoice "
                    + "e-mail. It pays nothing: to pay, call make_payment with the details, and the customer is "
                    + "asked to confirm.",
            generateOutputSchema = true,
            annotations = @McpTool.McpAnnotations(title = "Read a payment request",
                    readOnlyHint = true, destructiveHint = false,
                    idempotentHint = true, openWorldHint = true))
    public PaymentRequest readPaymentRequest(McpModernRequestContext ctx,
            @McpToolParam(description = "The payment request link the shop sent, starting with https://",
                    required = true) String url) {
        AccountTools.ownCustomer(ctx);                  // the sign-in must be linked to a customer
        try {
            return checkDocument(fetcher.fetchJson(url));
        }
        catch (PaymentRequestFetcher.Refused refused) {
            throw new RecoverableToolError(refused.getMessage());
        }
    }

    /** Every field present, nothing extra, each in its expected form. The first problem found is reported. */
    static PaymentRequest checkDocument(JsonNode document) {
        if (!document.isObject()) {
            throw new RecoverableToolError(NOT_VALID.formatted("not an object"));
        }
        Set<String> names = new TreeSet<>(BY_CODE_POINT);
        names.addAll(FIELDS.keySet());
        names.add("reference");
        Set<String> expected = Set.copyOf(names);
        names.addAll(document.propertyNames());
        for (String name : names) {
            if (!expected.contains(name)) {
                throw new RecoverableToolError(NOT_VALID.formatted("unexpected field"));
            }
            JsonNode value = document.get(name);
            if (value == null || !value.isString()) {
                throw new RecoverableToolError(NOT_VALID.formatted(name));
            }
            String text = value.asString();
            boolean ok = name.equals("reference") ? Reference.problem(text) == null
                    : FIELDS.get(name).matcher(text).matches();
            if (!ok) {
                throw new RecoverableToolError(NOT_VALID.formatted(name));
            }
        }
        return new PaymentRequest(document.get("merchant").asString(), document.get("payee_account_id").asString(),
                document.get("amount").asString(), document.get("currency").asString(),
                document.get("reference").asString(), document.get("due_on").asString());
    }
}

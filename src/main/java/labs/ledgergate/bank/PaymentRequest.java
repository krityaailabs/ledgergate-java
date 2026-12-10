package labs.ledgergate.bank;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonPropertyDescription;

/** A shop's request to be paid, read from a link. Not a payment: make_payment still asks the user. */
public record PaymentRequest(
        @JsonProperty(required = true) @JsonPropertyDescription("The shop asking to be paid") String merchant,
        @JsonProperty(value = "payee_account_id", required = true)
        @JsonPropertyDescription("Account the shop wants the money in, for example A-2003") String payeeAccountId,
        @JsonProperty(required = true)
        @JsonPropertyDescription("Decimal string with two places, for example 42.50") String amount,
        @JsonProperty(required = true) @JsonPropertyDescription("ISO 4217 currency code") String currency,
        @JsonProperty(required = true) @JsonPropertyDescription("Reference to use for the payment") String reference,
        @JsonProperty(value = "due_on", required = true)
        @JsonPropertyDescription("Date the shop wants to be paid by, ISO 8601 (YYYY-MM-DD)") String dueOn) {
}

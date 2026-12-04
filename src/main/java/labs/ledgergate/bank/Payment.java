package labs.ledgergate.bank;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonPropertyDescription;
import io.swagger.v3.oas.annotations.media.Schema;

/** The outcome of make_payment. Money is a decimal string with two places. */
public record Payment(
        // null when cancelled: the output schema must allow it, or the SDK rejects the result.
        @JsonProperty(value = "payment_id", required = true) @JsonInclude(JsonInclude.Include.ALWAYS)
        @Schema(nullable = true)
        @JsonPropertyDescription("Payment id, for example P-50001; null when cancelled") String paymentId,
        @JsonProperty(required = true)
        @JsonPropertyDescription("completed, or cancelled by the user") String status,
        @JsonProperty(value = "from_account_id", required = true)
        @JsonPropertyDescription("Account the money leaves") String fromAccountId,
        @JsonProperty(value = "to_account_id", required = true)
        @JsonPropertyDescription("Account the money arrives in") String toAccountId,
        @JsonProperty(required = true) @JsonPropertyDescription("Decimal string with two places") String amount,
        @JsonProperty(required = true) @JsonPropertyDescription("ISO 4217 currency code") String currency,
        @JsonProperty(required = true) @JsonPropertyDescription("The payer's reference") String reference,
        @JsonProperty(value = "balance_after", required = true) @JsonInclude(JsonInclude.Include.ALWAYS)
        @Schema(nullable = true)
        @JsonPropertyDescription("Balance of the paying account after the payment; null when cancelled")
        String balanceAfter) {
}

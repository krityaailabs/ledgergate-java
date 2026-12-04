package labs.ledgergate.bank;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonPropertyDescription;

/** One booked transaction. Money is a signed decimal string: negative leaves the account. */
public record Transaction(
        @JsonProperty(value = "transaction_id", required = true)
        @JsonPropertyDescription("Transaction id, for example T-10023") String transactionId,
        @JsonProperty(value = "booked_on", required = true)
        @JsonPropertyDescription("Booking date, ISO 8601 (YYYY-MM-DD)") String bookedOn,
        @JsonProperty(required = true) @JsonPropertyDescription("What the payment was for") String description,
        @JsonProperty(required = true)
        @JsonPropertyDescription("Signed decimal string: negative leaves the account") String amount,
        @JsonProperty(required = true) @JsonPropertyDescription("ISO 4217 currency code") String currency,
        @JsonProperty(value = "balance_after", required = true)
        @JsonPropertyDescription("Account balance after this transaction") String balanceAfter) {
}

package labs.ledgergate.bank;

import java.util.List;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonPropertyDescription;

/** One account's month: its transactions, oldest first, and the totals in and out (release 1.0). */
public record Statement(
        @JsonProperty(value = "account_id", required = true)
        @JsonPropertyDescription("Account id, for example A-2001") String accountId,
        @JsonProperty(required = true) @JsonPropertyDescription("The month, YYYY-MM") String month,
        @JsonProperty(required = true) @JsonPropertyDescription("ISO 4217 currency code") String currency,
        @JsonProperty(required = true) @JsonPropertyDescription("The month's transactions, oldest first")
        List<Transaction> transactions,
        @JsonProperty(value = "money_in", required = true)
        @JsonPropertyDescription("Sum of the month's credits, a decimal string") String moneyIn,
        @JsonProperty(value = "money_out", required = true)
        @JsonPropertyDescription("Sum of the month's debits, a positive decimal string") String moneyOut) {
}

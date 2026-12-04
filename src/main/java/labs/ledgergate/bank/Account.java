package labs.ledgergate.bank;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonPropertyDescription;

/** One account. Money is a decimal string with two places, never a double. */
public record Account(
        @JsonProperty(value = "account_id", required = true)
        @JsonPropertyDescription("Account id, for example A-2001") String accountId,
        @JsonProperty(value = "customer_id", required = true)
        @JsonPropertyDescription("Id of the customer who owns the account") String customerId,
        @JsonProperty(required = true) @JsonPropertyDescription("Kind of account: current or savings") String type,
        @JsonProperty(required = true)
        @JsonPropertyDescription("ISO 4217 currency code, for example GBP") String currency,
        @JsonProperty(required = true)
        @JsonPropertyDescription("Current balance as a decimal string, for example 1250.00") String balance,
        @JsonProperty(required = true)
        @JsonPropertyDescription("open or frozen; a frozen account accepts no payments") String status) {
}

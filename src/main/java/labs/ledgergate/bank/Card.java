package labs.ledgergate.bank;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonPropertyDescription;

/** One card, as the Cards service reports it. Only the last four digits are ever shown. */
public record Card(
        @JsonProperty(value = "card_id", required = true)
        @JsonPropertyDescription("Card id, for example K-3004") String cardId,
        @JsonProperty(value = "account_id", required = true)
        @JsonPropertyDescription("The account the card pays from") String accountId,
        @JsonProperty(required = true) @JsonPropertyDescription("Kind of card: debit or credit") String type,
        @JsonProperty(required = true) @JsonPropertyDescription("Last four digits of the card number") String last4,
        @JsonProperty(required = true)
        @JsonPropertyDescription("active or blocked; a blocked card pays nothing") String status) {
}

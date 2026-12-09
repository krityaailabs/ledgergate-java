package labs.ledgergate.bank;

import java.util.List;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonPropertyDescription;

/** The result of list_cards. */
public record CardList(
        @JsonProperty(required = true) @JsonPropertyDescription("The signed-in customer's cards") List<Card> cards) {
}

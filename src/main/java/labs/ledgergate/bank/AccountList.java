package labs.ledgergate.bank;

import java.util.List;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonPropertyDescription;

/** The result of list_accounts. */
public record AccountList(
        @JsonProperty(required = true) @JsonPropertyDescription("The customer's accounts")
        List<AccountSummary> accounts) {
}

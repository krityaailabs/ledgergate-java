package labs.ledgergate.bank;

import java.util.List;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonPropertyDescription;
import io.swagger.v3.oas.annotations.media.Schema;

/** One page of an account's transactions. */
public record TransactionPage(
        @JsonProperty(required = true) @JsonPropertyDescription("One page, newest first")
        List<Transaction> transactions,
        // null on the last page: the output schema must allow it, or the SDK rejects the result.
        @JsonProperty("next_cursor") @JsonInclude(JsonInclude.Include.ALWAYS) @Schema(nullable = true)
        @JsonPropertyDescription("Pass this back as cursor for the next page; null on the last page")
        String nextCursor) {
}

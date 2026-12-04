package labs.ledgergate.bank;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonPropertyDescription;

/** Opening hours of one branch. Synthetic data: no real bank, no real place. */
public record BranchHours(
        @JsonProperty(value = "branch_code", required = true)
        @JsonPropertyDescription("Branch code, for example LG-001") String branchCode,
        @JsonProperty(required = true) @JsonPropertyDescription("Branch name") String name,
        @JsonProperty(required = true) @JsonPropertyDescription("City of the branch") String city,
        @JsonProperty(required = true)
        @JsonPropertyDescription("Weekday opening time, 24-hour clock") String opens,
        @JsonProperty(required = true)
        @JsonPropertyDescription("Weekday closing time, 24-hour clock") String closes,
        @JsonProperty(value = "open_saturday", required = true)
        @JsonPropertyDescription("True when the branch opens on Saturday") boolean openSaturday) {
}

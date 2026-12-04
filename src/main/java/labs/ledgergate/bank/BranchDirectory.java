package labs.ledgergate.bank;

import java.util.Map;
import java.util.TreeMap;

import org.springframework.stereotype.Component;

/** Synthetic branch data for the Section 1 preview server. */
@Component
public class BranchDirectory {

    private final Map<String, BranchHours> branches = new TreeMap<>(Map.of(
            "LG-001", new BranchHours("LG-001", "Harbour Street", "Northbridge", "09:00", "17:00", true),
            "LG-002", new BranchHours("LG-002", "Calder Quay", "Elmfield", "09:30", "16:30", false),
            "LG-003", new BranchHours("LG-003", "Mill Lane", "Westmoor", "08:30", "17:30", true)));

    public BranchHours find(String branchCode) {
        BranchHours branch = branches.get(branchCode);
        if (branch == null) {
            // Spring AI 2.1.0 writes a tool error as the exception's message, a new line, then the
            // message of its root cause. With no cause the text would appear twice, so the list of
            // known codes is the cause.
            throw new IllegalArgumentException("Unknown branch code '" + branchCode + "'.",
                    new IllegalArgumentException("Known codes: " + String.join(", ", branches.keySet()) + "."));
        }
        return branch;
    }
}

package labs.ledgergate;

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
            throw new IllegalArgumentException("Unknown branch code '" + branchCode + "'. Known codes: "
                    + String.join(", ", branches.keySet()) + ".");
        }
        return branch;
    }
}

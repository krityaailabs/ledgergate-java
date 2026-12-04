package labs.ledgergate.tools;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.modelcontextprotocol.modern.McpSchema.CallToolOutcome;
import io.modelcontextprotocol.modern.McpSchema.CallToolResult;
import io.modelcontextprotocol.modern.McpSchema.ElicitFormRequest;
import io.modelcontextprotocol.modern.McpSchema.ElicitResult;
import io.modelcontextprotocol.modern.McpSchema.ErrorCodes;
import io.modelcontextprotocol.modern.McpSchema.InputRequiredResult;
import io.modelcontextprotocol.spec.McpError;
import org.springframework.ai.mcp.annotation.McpClientCapability;
import org.springframework.ai.mcp.annotation.McpTool;
import org.springframework.ai.mcp.annotation.McpToolParam;
import org.springframework.ai.mcp.annotation.context.McpModernRequestContext;
import org.springframework.stereotype.Component;

import labs.ledgergate.bank.BranchDirectory;
import labs.ledgergate.bank.BranchHours;

/**
 * The two preview tools used in Sections 0 and 1. Neither touches customer data.
 * You build the real LedgerGate tools from Section 2 onwards.
 */
@Component
public class BranchTools {

    private final BranchDirectory directory;

    public BranchTools(BranchDirectory directory) {
        this.directory = directory;
    }

    @McpTool(name = "get_branch_hours",
            title = "Get branch opening hours",
            description = "Opening hours of one LedgerGate branch: weekday times and whether it opens on Saturday. "
                    + "Use it when the customer asks when a branch is open. "
                    + "Pass the branch code, for example LG-001.",
            generateOutputSchema = true,
            annotations = @McpTool.McpAnnotations(title = "Get branch opening hours",
                    readOnlyHint = true, destructiveHint = false,
                    idempotentHint = true, openWorldHint = false))
    public BranchHours getBranchHours(
            @McpToolParam(description = "Branch code, for example LG-001", required = true) String branch) {
        return directory.find(branch);
    }

    @McpTool(name = "book_branch_appointment",
            title = "Book a branch appointment",
            description = "Book an appointment at a LedgerGate branch, about a topic the customer names. "
                    + "The user is asked to confirm before anything is booked. "
                    + "Pass the branch code and the topic.",
            requiredCapabilities = McpClientCapability.ELICITATION_FORM,
            annotations = @McpTool.McpAnnotations(title = "Book a branch appointment",
                    readOnlyHint = false, destructiveHint = false,
                    idempotentHint = true, openWorldHint = false))
    public CallToolOutcome bookBranchAppointment(McpModernRequestContext ctx,
            @McpToolParam(description = "Branch code, for example LG-001", required = true) String branch,
            @McpToolParam(description = "What the customer wants to discuss", required = true) String topic) {
        BranchHours hours = directory.find(branch);
        // The state names the exact request the question was asked for.
        String expectedState = "appointment:" + branch + ":" + topic;
        ElicitResult answer = ctx.inputResponse("confirm", ElicitResult.class);
        if (answer != null && !expectedState.equals(ctx.requestState())) {
            // An answer given for one booking must never confirm a different one.
            throw McpError.builder(ErrorCodes.INVALID_PARAMS)
                    .message("Invalid or expired requestState")
                    .build();
        }
        if (answer == null) {
            Map<String, Object> schema = Map.of(
                    "type", "object",
                    "properties", Map.of("confirm",
                            Map.of("type", "boolean", "title", "Confirm the appointment")),
                    "required", List.of("confirm"));
            return InputRequiredResult.builder()
                    .elicit("confirm", ElicitFormRequest.builder(
                            "Book an appointment at " + hours.name() + " about " + topic + "?", schema).build())
                    .requestState(expectedState)
                    .build();
        }
        boolean confirmed = answer.action() == ElicitResult.Action.ACCEPT
                && answer.content() != null
                && Boolean.TRUE.equals(answer.content().get("confirm"));
        Map<String, Object> appointment = new LinkedHashMap<>();
        appointment.put("branch_code", branch);
        appointment.put("topic", topic);
        appointment.put("status", confirmed ? "booked" : "cancelled");
        return CallToolResult.builder().structuredContent(appointment).build();
    }
}

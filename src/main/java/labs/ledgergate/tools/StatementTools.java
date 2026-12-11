package labs.ledgergate.tools;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import org.springframework.ai.mcp.annotation.McpTool;
import org.springframework.ai.mcp.annotation.McpToolParam;
import org.springframework.ai.mcp.annotation.context.McpModernRequestContext;
import org.springframework.stereotype.Component;

import labs.ledgergate.bank.Account;
import labs.ledgergate.bank.BankData;
import labs.ledgergate.bank.Statement;
import labs.ledgergate.bank.Transaction;

/** Statement tool (release 1.0): one account's transactions for one calendar month, with the totals. */
@Component
public class StatementTools {

    static final Pattern MONTH = Pattern.compile("\\d{4}-(0[1-9]|1[0-2])");
    static final String BAD_MONTH = "month must look like 2026-11 (year, then month).";

    private final BankData bank;

    public StatementTools(BankData bank) {
        this.bank = bank;
    }

    @McpTool(name = "get_statement",
            title = "Get a monthly statement",
            description = "One account's statement for one calendar month: its transactions, oldest first, "
                    + "and the totals in and out. "
                    + "Use it when the customer asks for a statement or a monthly summary. "
                    + "Pass the account id and the month, for example A-2001 and 2026-11.",
            generateOutputSchema = true,
            annotations = @McpTool.McpAnnotations(title = "Get a monthly statement",
                    readOnlyHint = true, destructiveHint = false,
                    idempotentHint = true, openWorldHint = false))
    public Statement getStatement(McpModernRequestContext ctx,
            @McpToolParam(description = "Account id, for example A-2001", required = true) String account_id,
            @McpToolParam(description = "The month, YYYY-MM, for example 2026-11", required = true) String month) {
        String customer = AccountTools.ownCustomer(ctx);     // the token's customer, never an argument
        Account found = bank.account(account_id);
        if (found == null || !found.customerId().equals(customer)) {   // someone else's account is "unknown"
            throw new RecoverableToolError(AccountTools.UNKNOWN_ACCOUNT.formatted(account_id));
        }
        if (!MONTH.matcher(month).matches()) {
            throw new RecoverableToolError(BAD_MONTH);
        }
        List<Transaction> all = bank.transactionsOf(account_id);
        List<Transaction> rows = new ArrayList<>();
        BigDecimal in = BigDecimal.ZERO;
        BigDecimal out = BigDecimal.ZERO;
        for (int i = all.size() - 1; i >= 0; i--) {         // the data is newest first; a statement is oldest first
            Transaction t = all.get(i);
            if (!t.bookedOn().startsWith(month + "-")) {
                continue;
            }
            rows.add(t);
            BigDecimal amount = new BigDecimal(t.amount());
            if (amount.signum() > 0) {
                in = in.add(amount);
            }
            else if (amount.signum() < 0) {
                out = out.subtract(amount);
            }
        }
        return new Statement(account_id, month, found.currency(), rows,
                in.setScale(2).toPlainString(), out.setScale(2).toPlainString());
    }
}

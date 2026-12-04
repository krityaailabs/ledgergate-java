package labs.ledgergate.tools;

import java.util.List;

import org.springframework.ai.mcp.annotation.McpTool;
import org.springframework.ai.mcp.annotation.McpToolParam;
import org.springframework.stereotype.Component;

import labs.ledgergate.bank.BankData;
import labs.ledgergate.bank.Transaction;
import labs.ledgergate.bank.TransactionPage;

/** Transaction tools: an account's history, one page at a time. */
@Component
public class TransactionTools {

    static final int MAX_LIMIT = 50;
    static final String BAD_LIMIT = "limit must be between 1 and " + MAX_LIMIT + ".";

    private final BankData bank;

    public TransactionTools(BankData bank) {
        this.bank = bank;
    }

    @McpTool(name = "list_transactions",
            title = "List an account's transactions",
            description = "List an account's transactions, newest first, one page at a time.",
            generateOutputSchema = true,
            annotations = @McpTool.McpAnnotations(title = "List an account's transactions",
                    readOnlyHint = true, destructiveHint = false,
                    idempotentHint = true, openWorldHint = false))
    public TransactionPage listTransactions(
            @McpToolParam(description = "Account id, for example A-2001", required = true) String account_id,
            @McpToolParam(description = "Transactions per page, 1 to 50", required = false) Integer limit,
            @McpToolParam(description = "next_cursor from the previous page; leave out for the first",
                    required = false) String cursor) {
        if (bank.account(account_id) == null) {
            throw new RecoverableToolError(AccountTools.UNKNOWN_ACCOUNT.formatted(account_id));
        }
        int size = limit == null ? 10 : limit;
        if (size < 1 || size > MAX_LIMIT) {
            throw new RecoverableToolError(BAD_LIMIT);
        }
        List<Transaction> rows = bank.transactionsOf(account_id);
        // TODO(lab s02): read the cursor, return the next page, and set next_cursor.
        return new TransactionPage(rows.subList(0, Math.min(size, rows.size())), null);
    }
}

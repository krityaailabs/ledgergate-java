package labs.ledgergate.tools;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;

import org.springframework.ai.mcp.annotation.McpTool;
import org.springframework.ai.mcp.annotation.McpToolParam;
import org.springframework.ai.mcp.annotation.context.McpModernRequestContext;
import org.springframework.stereotype.Component;

import labs.ledgergate.bank.Account;
import labs.ledgergate.bank.BankData;
import labs.ledgergate.bank.Transaction;
import labs.ledgergate.bank.TransactionPage;

/** Transaction tools: an account's history, one page at a time. */
@Component
public class TransactionTools {

    static final int MAX_LIMIT = 50;
    static final String BAD_LIMIT = "limit must be between 1 and " + MAX_LIMIT + ".";
    static final String BAD_CURSOR = "This cursor is not valid for this account. Start again without a cursor.";

    private final BankData bank;

    public TransactionTools(BankData bank) {
        this.bank = bank;
    }

    @McpTool(name = "list_transactions",
            title = "List an account's transactions",
            description = "An account's transactions, newest first, one page at a time. "
                    + "Use it when the customer asks what was paid in or out. Pass the account id. "
                    + "To read on, pass the next_cursor from the previous page; it is null on the last page.",
            generateOutputSchema = true,
            annotations = @McpTool.McpAnnotations(title = "List an account's transactions",
                    readOnlyHint = true, destructiveHint = false,
                    idempotentHint = true, openWorldHint = false))
    public TransactionPage listTransactions(McpModernRequestContext ctx,
            @McpToolParam(description = "Account id, for example A-2001", required = true) String account_id,
            @McpToolParam(description = "Transactions per page, 1 to 50", required = false) Integer limit,
            @McpToolParam(description = "next_cursor from the previous page; leave out for the first",
                    required = false) String cursor) {
        String customer = AccountTools.ownCustomer(ctx);   // the token's customer, never an argument
        Account found = bank.account(account_id);
        if (found == null || !found.customerId().equals(customer)) {   // someone else's account is "unknown"
            throw new RecoverableToolError(AccountTools.UNKNOWN_ACCOUNT.formatted(account_id));
        }
        int size = limit == null ? 10 : limit;
        if (size < 1 || size > MAX_LIMIT) {
            throw new RecoverableToolError(BAD_LIMIT);
        }
        List<Transaction> rows = bank.transactionsOf(account_id);
        int start = cursor == null || cursor.isEmpty() ? 0 : readCursor(cursor, account_id, rows.size());
        int end = Math.min(start + size, rows.size());
        String next = start + size < rows.size() ? makeCursor(account_id, start + size) : null;
        return new TransactionPage(rows.subList(Math.min(start, rows.size()), end), next);
    }

    /** Opaque to the client: where the next page starts. Not a secret, and not signed. */
    static String makeCursor(String accountId, int offset) {
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString((accountId + ":" + offset).getBytes(StandardCharsets.UTF_8));
    }

    /**
     * The offset a cursor points at, or a tool error if it was not made for this account.
     * A cursor this server made always points inside the list; anything else is refused the same way.
     */
    static int readCursor(String cursor, String accountId, int total) {
        try {
            String raw = new String(Base64.getUrlDecoder().decode(cursor), StandardCharsets.UTF_8);
            int colon = raw.lastIndexOf(':');
            if (colon < 0 || !raw.substring(0, colon).equals(accountId)) {
                throw new IllegalArgumentException();
            }
            String digits = raw.substring(colon + 1);
            // ASCII digits only: no sign, and no digits of another script (Character.isDigit would take them)
            if (digits.isEmpty() || !digits.chars().allMatch(c -> c >= '0' && c <= '9')) {
                throw new IllegalArgumentException();
            }
            int offset = Integer.parseInt(digits);
            if (offset >= total) {
                throw new IllegalArgumentException();
            }
            return offset;
        }
        catch (IllegalArgumentException e) {
            throw new RecoverableToolError(BAD_CURSOR);
        }
    }
}

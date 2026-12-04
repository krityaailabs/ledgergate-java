package labs.ledgergate.tools;

import org.springframework.ai.mcp.annotation.McpTool;
import org.springframework.ai.mcp.annotation.McpToolParam;
import org.springframework.stereotype.Component;

import labs.ledgergate.bank.Account;
import labs.ledgergate.bank.AccountList;
import labs.ledgergate.bank.BankData;

/**
 * Account tools: read-only lookups on the bank's accounts.
 * Parameter names are the argument names on the wire, so they are written in snake_case, the same as
 * the Python track's, even though Java would usually say customerId.
 */
@Component
public class AccountTools {

    // Errors a model can act on: say what was wrong and what to do next (lecture 2.6).
    static final String UNKNOWN_CUSTOMER = "Unknown customer '%s'. Customer ids look like C-1001.";
    static final String UNKNOWN_ACCOUNT =
            "Unknown account '%s'. Call list_accounts with the customer id to see their accounts.";

    private final BankData bank;

    public AccountTools(BankData bank) {
        this.bank = bank;
    }

    @McpTool(name = "list_accounts",
            title = "List a customer's accounts",
            description = "List one customer's accounts, with each account's type, currency and balance. "
                    + "Use it first when you know the customer but not the account. "
                    + "Pass the customer id, for example C-1001.",
            generateOutputSchema = true,
            annotations = @McpTool.McpAnnotations(title = "List a customer's accounts",
                    readOnlyHint = true, destructiveHint = false,
                    idempotentHint = true, openWorldHint = false))
    public AccountList listAccounts(
            @McpToolParam(description = "Customer id, for example C-1001", required = true) String customer_id) {
        if (!bank.hasCustomer(customer_id)) {
            throw new RecoverableToolError(UNKNOWN_CUSTOMER.formatted(customer_id));
        }
        return new AccountList(bank.accountsOf(customer_id));
    }

    @McpTool(name = "get_account",
            title = "Get one account",
            description = "One account in full: owner, type, currency, balance, and whether it is open or frozen. "
                    + "Use it when you have an account id and need its balance or status. "
                    + "Pass the account id, for example A-2001.",
            generateOutputSchema = true,
            annotations = @McpTool.McpAnnotations(title = "Get one account",
                    readOnlyHint = true, destructiveHint = false,
                    idempotentHint = true, openWorldHint = false))
    public Account getAccount(
            @McpToolParam(description = "Account id, for example A-2001", required = true) String account_id) {
        Account found = bank.account(account_id);
        if (found == null) {
            throw new RecoverableToolError(UNKNOWN_ACCOUNT.formatted(account_id));
        }
        return found;
    }
}

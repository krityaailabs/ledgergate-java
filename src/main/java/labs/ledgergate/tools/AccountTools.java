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

    private final BankData bank;

    public AccountTools(BankData bank) {
        this.bank = bank;
    }

    @McpTool(name = "list_accounts",
            title = "List a customer's accounts",
            description = "List the accounts of one customer, with each account's type, currency and balance.",
            generateOutputSchema = true,
            annotations = @McpTool.McpAnnotations(title = "List a customer's accounts",
                    readOnlyHint = true, destructiveHint = false,
                    idempotentHint = true, openWorldHint = false))
    public AccountList listAccounts(
            @McpToolParam(description = "Customer id, for example C-1001", required = true) String customer_id) {
        return new AccountList(bank.accountsOf(customer_id));
    }

    @McpTool(name = "get_account",
            title = "Get one account",
            description = "Get one account: its owner, type, currency, balance and whether it is open or frozen.",
            generateOutputSchema = true,
            annotations = @McpTool.McpAnnotations(title = "Get one account",
                    readOnlyHint = true, destructiveHint = false,
                    idempotentHint = true, openWorldHint = false))
    public Account getAccount(
            @McpToolParam(description = "Account id, for example A-2001", required = true) String account_id) {
        return bank.account(account_id);
    }
}

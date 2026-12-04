package labs.ledgergate.bank;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** The bank's synthetic data, loaded from bank.json, the same file the Python track ships. */
@Component
public class BankData {

    private final Map<String, JsonNode> customers = new LinkedHashMap<>();
    private final Map<String, JsonNode> accounts = new LinkedHashMap<>();
    private JsonNode transactions;

    public BankData() {
        try (InputStream in = BankData.class.getResourceAsStream("/bank.json")) {
            JsonNode root = JsonMapper.builder().build().readTree(in);
            root.get("customers").forEach(c -> customers.put(c.get("customer_id").asString(), c));
            root.get("accounts").forEach(a -> accounts.put(a.get("account_id").asString(), a));
            transactions = root.get("transactions");
        }
        catch (IOException e) {
            throw new UncheckedIOException("bank.json could not be read", e);
        }
    }

    public boolean hasCustomer(String customerId) {
        return customers.containsKey(customerId);
    }

    /** One account, or null when there is no such account. */
    public Account account(String accountId) {
        JsonNode a = accounts.get(accountId);
        return a == null ? null : new Account(a.get("account_id").asString(), a.get("customer_id").asString(),
                a.get("type").asString(), a.get("currency").asString(), a.get("balance").asString(),
                a.get("status").asString());
    }

    /** The customer's accounts, in account-id order. */
    public List<AccountSummary> accountsOf(String customerId) {
        return accounts.values().stream()
                .filter(a -> a.get("customer_id").asString().equals(customerId))
                .map(a -> new AccountSummary(a.get("account_id").asString(), a.get("type").asString(),
                        a.get("currency").asString(), a.get("balance").asString()))
                .toList();
    }

    /** All of an account's transactions, newest first (the order of bank.json). */
    public List<Transaction> transactionsOf(String accountId) {
        JsonNode rows = transactions.get(accountId);
        if (rows == null) {
            return List.of();
        }
        List<Transaction> out = new ArrayList<>();
        rows.forEach(t -> out.add(new Transaction(t.get("transaction_id").asString(), t.get("booked_on").asString(),
                t.get("description").asString(), t.get("amount").asString(), t.get("currency").asString(),
                t.get("balance_after").asString())));
        return out;
    }
}

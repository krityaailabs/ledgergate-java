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
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The bank's synthetic data, loaded from bank.json, the same file the Python track ships.
 * From Section 3 payments change it, in this process only (one copy: see Section 3). Every method is
 * synchronized, so a reader never sees half a payment.
 */
@Component
public class BankData {

    private final Map<String, JsonNode> customers = new LinkedHashMap<>();
    private final Map<String, ObjectNode> accounts = new LinkedHashMap<>();
    private ObjectNode transactions;

    public BankData() {
        try (InputStream in = BankData.class.getResourceAsStream("/bank.json")) {
            JsonNode root = JsonMapper.builder().build().readTree(in);
            root.get("customers").forEach(c -> customers.put(c.get("customer_id").asString(), c));
            root.get("accounts").forEach(a -> accounts.put(a.get("account_id").asString(), (ObjectNode) a));
            transactions = (ObjectNode) root.get("transactions");
        }
        catch (IOException e) {
            throw new UncheckedIOException("bank.json could not be read", e);
        }
    }

    public synchronized boolean hasCustomer(String customerId) {
        return customers.containsKey(customerId);
    }

    /** One account, or null when there is no such account. */
    public synchronized Account account(String accountId) {
        JsonNode a = accounts.get(accountId);
        return a == null ? null : new Account(a.get("account_id").asString(), a.get("customer_id").asString(),
                a.get("type").asString(), a.get("currency").asString(), a.get("balance").asString(),
                a.get("status").asString());
    }

    /** The customer's accounts, in account-id order. */
    public synchronized List<AccountSummary> accountsOf(String customerId) {
        return accounts.values().stream()
                .filter(a -> a.get("customer_id").asString().equals(customerId))
                .map(a -> new AccountSummary(a.get("account_id").asString(), a.get("type").asString(),
                        a.get("currency").asString(), a.get("balance").asString()))
                .toList();
    }

    /** All of an account's transactions, newest first (the order of bank.json). */
    public synchronized List<Transaction> transactionsOf(String accountId) {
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

    /** The highest transaction number in the bank, for example 10023 for T-10023. */
    synchronized int highestTransactionNumber() {
        int highest = 0;
        for (JsonNode rows : transactions.values()) {
            for (JsonNode t : rows) {
                highest = Math.max(highest, Integer.parseInt(t.get("transaction_id").asString().substring(2)));
            }
        }
        return highest;
    }

    /** Sets an account's balance and puts its new transaction first. Called by the Ledger only. */
    synchronized void book(String accountId, String balance, Transaction t) {
        accounts.get(accountId).put("balance", balance);
        ArrayNode rows = transactions.has(accountId) ? (ArrayNode) transactions.get(accountId)
                : transactions.putArray(accountId);
        ObjectNode row = rows.insertObject(0);
        row.put("transaction_id", t.transactionId());
        row.put("booked_on", t.bookedOn());
        row.put("description", t.description());
        row.put("amount", t.amount());
        row.put("currency", t.currency());
        row.put("balance_after", t.balanceAfter());
    }
}

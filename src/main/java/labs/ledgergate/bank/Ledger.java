package labs.ledgergate.bank;

import java.math.BigDecimal;
import java.time.LocalDate;

import org.springframework.stereotype.Component;

/** Moves money between two accounts. Everything lives in this process (one copy only: see Section 3). */
@Component
public class Ledger {

    private final BankData bank;
    private int nextPayment = 50001;

    public Ledger(BankData bank) {
        this.bank = bank;
    }

    /** What a posted payment gives back: its id and the payer's new balance. */
    public record Posted(String paymentId, String balanceAfter) {
    }

    /** Debit one account, credit the other, record both. */
    public Posted postPayment(String fromId, String toId, BigDecimal amount, String reference) {
        synchronized (bank) {   // the same lock every read takes: nobody sees half a payment
            String today = LocalDate.now().toString();
            int tid = bank.highestTransactionNumber() + 1;
            book(fromId, amount.negate(), "to " + toId, reference, today, tid);
            book(toId, amount, "from " + fromId, reference, today, tid + 1);
            String paymentId = "P-" + nextPayment++;
            return new Posted(paymentId, bank.account(fromId).balance());
        }
    }

    private void book(String accountId, BigDecimal signed, String other, String reference, String today, int tid) {
        Account acc = bank.account(accountId);
        String balance = new BigDecimal(acc.balance()).add(signed).setScale(2).toPlainString();
        bank.book(accountId, balance, new Transaction("T-" + tid, today, reference + " (" + other + ")",
                signed.setScale(2).toPlainString(), acc.currency(), balance));
    }
}

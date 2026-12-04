package labs.ledgergate;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.LinkedHashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

import labs.ledgergate.tools.PaymentTools;

/** The request digest is the same on both tracks: the expected value was computed by the Python track. */
class PaymentDigestTest {

    @Test
    void digestMatchesPythonsCanonicalJson() {
        Map<String, String> args = new LinkedHashMap<>();
        args.put("customer_id", "C-1004");
        args.put("from_account_id", "A-2006");
        args.put("to_account_id", "A-2007");
        args.put("amount", "25.00");
        args.put("reference", "Café \"top\"\u007f");
        args.put("idempotency_key", "pay-0001-lab");
        assertEquals("99d9ddd8498510520e0755898e19ece3d483179797f493272afdbde4d7f8f553",
                PaymentTools.requestDigest(args));
    }
}

package labs.ledgergate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import labs.ledgergate.bank.BankData;
import labs.ledgergate.bank.Transaction;
import labs.ledgergate.bank.TransactionPage;
import labs.ledgergate.tools.RecoverableToolError;
import labs.ledgergate.tools.TransactionTools;

/**
 * Lab checks. Each test compares your worksheet with a fingerprint of the right answers.
 * Run one section: ./mvnw test -Dtest=LabWorksheetTest -Dlab=s01
 */
class LabWorksheetTest {

    private static final Path LABS = Path.of("labs");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    static Stream<Arguments> cases() throws IOException {
        String only = System.getProperty("lab", "");
        List<Arguments> cases = new ArrayList<>();
        try (Stream<Path> sections = Files.list(LABS)) {
            for (Path section : sections.sorted().toList()) {
                String name = section.getFileName().toString();
                Path expected = section.resolve("expected.sha256.json");
                if (!Files.exists(expected) || (!only.isEmpty() && !only.equals(name))) {
                    continue;
                }
                for (String key : JSON.readTree(expected.toFile()).propertyNames()) {
                    cases.add(Arguments.of(name, key));
                }
            }
        }
        return cases.stream();
    }

    @ParameterizedTest(name = "{0}-{1}")
    @MethodSource("cases")
    void worksheetAnswer(String section, String key) throws Exception {
        JsonNode expected = JSON.readTree(LABS.resolve(section).resolve("expected.sha256.json").toFile());
        JsonNode answer = JSON.readTree(LABS.resolve(section).resolve("answers.json").toFile()).get(key);
        assertFalse(answer == null || answer.isNull(), section + ": '" + key + "' is still empty in answers.json");
        assertEquals(expected.get(key).asString(), fingerprint(answer.asString()),
                section + ": '" + key + "' is not what the server returns");
    }

    private static String fingerprint(String value) throws NoSuchAlgorithmException {
        byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest(value.strip().toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(digest);
    }

    // --- Section 2 lab: paging in list_transactions ----------------------------------
    // These call the tool directly. At tag s02-start they fail by design.

    private static final TransactionTools TOOLS = new TransactionTools(new BankData());

    private static void onlyForS02() {
        String only = System.getProperty("lab", "");
        assumeTrue(only.isEmpty() || only.equals("s02"));
    }

    @Test
    void s02FirstPageHasTenAndACursor() {
        onlyForS02();
        TransactionPage page = TOOLS.listTransactions("A-2001", null, null);
        assertEquals(10, page.transactions().size());
        assertTrue(page.nextCursor() != null && !page.nextCursor().isEmpty());
    }

    @Test
    void s02PagesCoverEveryTransactionOnceNewestFirst() {
        onlyForS02();
        List<String> seen = new ArrayList<>();
        List<Integer> sizes = new ArrayList<>();
        String cursor = null;
        do {
            TransactionPage page = TOOLS.listTransactions("A-2001", null, cursor);
            sizes.add(page.transactions().size());
            page.transactions().stream().map(Transaction::transactionId).forEach(seen::add);
            cursor = page.nextCursor();
        } while (cursor != null);
        assertEquals(List.of(10, 10, 3), sizes);
        assertEquals(23, seen.stream().distinct().count());
        assertEquals(seen.stream().sorted(java.util.Comparator.reverseOrder()).toList(), seen);
        assertNull(cursor);
    }

    @Test
    void s02PagesFollowTheLimit() {
        onlyForS02();
        List<Integer> sizes = new ArrayList<>();
        String cursor = null;
        do {
            TransactionPage page = TOOLS.listTransactions("A-2001", 7, cursor);
            sizes.add(page.transactions().size());
            cursor = page.nextCursor();
        } while (cursor != null);
        assertEquals(List.of(7, 7, 7, 2), sizes);
    }

    @Test
    void s02ACursorFromAnotherAccountIsRefused() {
        onlyForS02();
        String cursor = TOOLS.listTransactions("A-2001", null, null).nextCursor();
        RecoverableToolError error = assertThrows(RecoverableToolError.class,
                () -> TOOLS.listTransactions("A-2002", null, cursor));
        assertEquals("This cursor is not valid for this account. Start again without a cursor.", error.getMessage());
    }
}

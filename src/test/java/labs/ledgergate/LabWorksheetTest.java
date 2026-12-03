package labs.ledgergate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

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

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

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
}

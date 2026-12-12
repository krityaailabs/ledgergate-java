package labs.ledgergate.observe;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

import io.opentelemetry.api.trace.SpanContext;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Section 12.3: the audit log. Who did what, through which client, to which customer, when, and with what outcome.
 *
 * <p>It is not telemetry. Telemetry may be sampled, batched or dropped; this file is written for every tool call
 * and every refusal of a signed-in user (a missing scope; a request with no valid token is only counted), one JSON
 * line per record, and never edited. Each record carries the hash of the record
 * before it and its own hash (a hash chain), so an edited or deleted line shows when the chain is checked
 * (labs/s12/verify_audit.py, a separate program, checks it the way an auditor would).
 *
 * <p>A limit: the chain cannot show that its last records were cut off, because nothing after them points at them.
 * Copying the file (or just the hash of its last line) off the machine regularly, as lecture 12.9 says, is what
 * detects that: the copy's last hash must still be in the file.
 *
 * <p>Never in a record: a token, a secret, the tool's arguments (only their digest), free text from the model.
 * Every field is a string, so both tracks write the same bytes for the same record.
 */
public final class Audit {

    /** The "previous hash" of the first record. */
    public static final String GENESIS = "0".repeat(64);
    private static final Log LOG = LogFactory.getLog("ledgergate.audit");   // the same logger names as Python
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'")
            .withZone(ZoneOffset.UTC);
    private static final Map<String, String> LAST = new HashMap<>();   // file -> hash of its last record

    /** The record could not be written. A payment must not go ahead without one. */
    public static class Unavailable extends RuntimeException {
        Unavailable(Throwable cause) {
            super("The audit record could not be written", cause);
        }
    }

    /** Who made the call: the token's "sub", its "azp" (the client), and its "customer_id"; "" when absent. */
    public record Who(String actor, String client, String customer) {
        public static final Who NOBODY = new Who("", "", "");

        public Who {
            actor = actor == null ? "" : actor;
            client = client == null ? "" : client;
            customer = customer == null ? "" : customer;
        }
    }

    private Audit() {
    }

    /** The audit file: the system property ledgergate.audit.file, else LEDGERGATE_AUDIT_FILE, else audit/. */
    public static Path path() {
        String file = System.getProperty("ledgergate.audit.file", System.getenv("LEDGERGATE_AUDIT_FILE"));
        return Path.of(file == null || file.isBlank() ? "audit/ledgergate-audit.jsonl" : file);
    }

    /** One byte string per value: keys sorted, no spaces, UTF-8. The same bytes as Python's json.dumps. */
    public static byte[] canonical(Object value) {
        StringBuilder out = new StringBuilder();
        write(out, value instanceof JsonNode node ? JSON.convertValue(node, Object.class) : value);
        return out.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void write(StringBuilder out, Object value) {
        switch (value) {
            case null -> out.append("null");
            case String s -> string(out, s);
            case Boolean b -> out.append(b);
            case Number n -> out.append(n);
            case Map<?, ?> map -> {
                out.append('{');
                boolean first = true;
                for (Map.Entry<?, ?> e : new TreeMap<>(map).entrySet()) {
                    if (!first) {
                        out.append(',');
                    }
                    first = false;
                    string(out, String.valueOf(e.getKey()));
                    out.append(':');
                    write(out, e.getValue());
                }
                out.append('}');
            }
            case List<?> list -> {
                out.append('[');
                for (int i = 0; i < list.size(); i++) {
                    if (i > 0) {
                        out.append(',');
                    }
                    write(out, list.get(i));
                }
                out.append(']');
            }
            default -> string(out, value.toString());
        }
    }

    /** A JSON string as Python writes it with ensure_ascii off: only quotes, backslashes and controls escaped. */
    private static void string(StringBuilder out, String s) {
        out.append('"');
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    }
                    else {
                        out.append(c);
                    }
                }
            }
        }
        out.append('"');
    }

    static String sha256(byte[] bytes) {
        try {
            return java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        }
        catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Proves which arguments a call had, if the original is ever produced, without storing them. */
    public static String argsDigest(Object arguments) {
        return sha256(canonical(arguments == null ? Map.of() : arguments));
    }

    /**
     * The hash of one record: SHA-256 of its canonical JSON, every field except "hash" itself.
     *
     * <p>The record includes "prev", the hash of the record before it. That is what chains them: change any earlier
     * record and its hash changes, so the next record's "prev" no longer matches.
     */
    public static String recordHash(Map<String, String> record) {
        Map<String, String> body = new TreeMap<>(record);
        body.remove("hash");
        return sha256(canonical(body));
    }

    private static String lastHash(Path file) throws IOException {
        String key = file.toAbsolutePath().toString();
        if (!LAST.containsKey(key)) {
            String last = GENESIS;
            if (Files.exists(file)) {
                for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                    if (!line.isBlank()) {
                        last = JSON.readTree(line).path("hash").asString(GENESIS);
                    }
                }
            }
            LAST.put(key, last);
        }
        return LAST.get(key);
    }

    /** Append one record. Throws Unavailable if it cannot be written to disk. */
    public static synchronized Map<String, String> write(Who who, String tool, String argsDigest, String outcome,
            SpanContext span) {
        Map<String, String> record = new LinkedHashMap<>();
        record.put("time", TIME.format(Instant.now()));
        record.put("id", UUID.randomUUID().toString());
        record.put("actor", who.actor());
        record.put("client", who.client());
        record.put("customer", who.customer());
        record.put("tool", tool);
        record.put("args_digest", argsDigest);
        record.put("outcome", outcome);
        record.put("trace_id", span != null && span.isValid() ? span.getTraceId() : "");
        Path file = path();
        try {
            record.put("prev", lastHash(file));
            record.put("hash", recordHash(record));
            if (file.getParent() != null) {
                Files.createDirectories(file.getParent());
            }
            byte[] line = (new String(canonical(record), StandardCharsets.UTF_8) + "\n")
                    .getBytes(StandardCharsets.UTF_8);
            try (FileChannel out = FileChannel.open(file, StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                    StandardOpenOption.APPEND)) {
                out.write(ByteBuffer.wrap(line));
                out.force(true);
            }
        }
        catch (IOException | RuntimeException cause) {
            LOG.error("Cannot write the audit record: " + cause);
            throw new Unavailable(cause);
        }
        LAST.put(file.toAbsolutePath().toString(), record.get("hash"));
        return record;
    }

    /** success, tool_error, input_required (a question for the user), or the JSON-RPC error code. */
    public static String outcome(JsonNode response, String kind) {
        if (kind != null) {
            return kind;
        }
        if (response != null && "input_required".equals(response.path("result").path("resultType").asString(""))) {
            return "input_required";
        }
        return "success";
    }

    /** The record of one tool call, after it ran. A read is not undone if this fails: it is logged and counted. */
    public static void toolCall(Who who, String tool, Object arguments, String outcome, SpanContext span) {
        try {
            write(who, tool, argsDigest(arguments), outcome, span);
        }
        catch (Unavailable e) {
            Telemetry.countAuditFailure();
        }
    }

    /** The record of a signed-in request refused before its tool ran: a missing scope. */
    public static void refused(Who who, String tool, String reason) {
        try {
            write(who, tool == null ? "" : tool, "", "refused:" + reason, null);
        }
        catch (Unavailable e) {
            Telemetry.countAuditFailure();
        }
    }

    /** Written before a payment moves money. If it cannot be written, the payment does not happen. */
    public static void paymentAuthorised(Who who, Map<String, String> arguments, SpanContext span) {
        try {
            write(who, "make_payment", argsDigest(arguments), "payment_authorised", span);
        }
        catch (Unavailable e) {
            Telemetry.countAuditFailure();
            throw e;
        }
    }
}

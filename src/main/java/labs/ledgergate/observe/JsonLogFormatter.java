package labs.ledgergate.observe;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.Map;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.spi.ILoggingEvent;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanContext;
import org.springframework.boot.logging.structured.StructuredLogFormatter;
import tools.jackson.databind.json.JsonMapper;

/**
 * Section 12.7: one JSON object per log line, with the same field names as the Python track: time, level, logger,
 * message, and trace_id and span_id when a span is active, so a log line leads to its trace. Fields the code adds
 * on purpose (refusal_reason) come from the MDC. An exception is named by its type only: its message can carry
 * input. Switched on with LOGGING_STRUCTURED_FORMAT_CONSOLE (the observability overlay sets it).
 */
public final class JsonLogFormatter implements StructuredLogFormatter<ILoggingEvent> {

    /** The only MDC keys that reach the log line. */
    public static final String REFUSAL_REASON = "refusal_reason";
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'")
            .withZone(ZoneOffset.UTC);

    @Override
    public String format(ILoggingEvent event) {
        Map<String, Object> line = new LinkedHashMap<>();
        line.put("time", TIME.format(Instant.ofEpochMilli(event.getTimeStamp())));
        line.put("level", event.getLevel() == Level.WARN ? "WARNING" : event.getLevel().toString());
        line.put("logger", event.getLoggerName());
        line.put("message", event.getFormattedMessage());
        SpanContext span = Span.current().getSpanContext();
        if (span.isValid()) {
            line.put("trace_id", span.getTraceId());
            line.put("span_id", span.getSpanId());
        }
        String reason = event.getMDCPropertyMap().get(REFUSAL_REASON);
        if (reason != null) {
            line.put(REFUSAL_REASON, reason);
        }
        if (event.getThrowableProxy() != null) {
            String type = event.getThrowableProxy().getClassName();
            line.put("exception", type.substring(type.lastIndexOf('.') + 1));
        }
        return JSON.writeValueAsString(line) + "\n";
    }
}

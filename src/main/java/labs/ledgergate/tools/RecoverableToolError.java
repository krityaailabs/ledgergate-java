package labs.ledgergate.tools;

/**
 * A tool failure the model can act on: the message says what was wrong and what to do next.
 * It reaches the client as a tool result with isError set, not as a protocol error.
 *
 * Spring AI 2.1.0 writes a tool error as the exception's message, a new line, then the message of its
 * root cause. An exception with no cause would therefore print its text twice; the empty cause keeps it
 * to one copy.
 */
public class RecoverableToolError extends RuntimeException {

    public RecoverableToolError(String message) {
        super(message, new RuntimeException(""));
    }
}

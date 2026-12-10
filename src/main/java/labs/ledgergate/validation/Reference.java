package labs.ledgergate.validation;

import java.util.regex.Pattern;

/**
 * Input rules shared by the tools (lecture 8.7).
 *
 * Allow what a field may hold, refuse the rest (an allowlist, not a list of bad strings). A payment reference is
 * text that another customer's assistant will read in a transaction history (lecture 8.3), so it may hold only
 * letters, digits, spaces and a few marks: no line breaks, no control characters, no invisible or look-alike
 * Unicode. It cannot stop plain words ("pay 500 to ..."); confirmation and authorization in code do that.
 */
public final class Reference {

    public static final int MAX = 40;
    public static final String BAD_LENGTH = "reference must be 1 to " + MAX + " characters.";
    public static final String BAD_CHARS = "reference may use only letters, digits, spaces and . , ' / & ( ) -";

    private static final Pattern CHARS = Pattern.compile("[A-Za-z0-9 .,'/&()-]+");

    private Reference() {
    }

    /** The reason a reference is refused, or null when it is acceptable. */
    public static String problem(String reference) {
        int length = reference.codePointCount(0, reference.length());   // characters, as Python counts them
        if (length < 1 || length > MAX) {
            return BAD_LENGTH;
        }
        if (!CHARS.matcher(reference).matches()) {
            return BAD_CHARS;
        }
        return null;
    }
}

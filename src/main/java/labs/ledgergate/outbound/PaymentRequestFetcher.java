package labs.ledgergate.outbound;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.Arrays;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Fetching a payment request from a link (lecture 8.7): the one place LedgerGate fetches an address it was given.
 *
 * The address comes from the model, which read it in an e-mail or a web page: anyone may have written it. Without
 * limits, LedgerGate would fetch whatever it is pointed at, inside the bank's network too (server-side request
 * forgery). So every fetch goes through these rules, in this order:
 *
 *  1. https only (http only when LEDGERGATE_ALLOW_HTTP_FETCH=true, for the lab's plain-HTTP sites);
 *  2. the host (with its port, if the address names one) must be on the list of known merchants, exactly
 *     (LEDGERGATE_PAYMENT_REQUEST_HOSTS); no user name or password in the address;
 *  3. no redirects are followed: a redirect could lead anywhere, after the host check has passed;
 *  4. the whole exchange must finish in FETCH_SECONDS;
 *  5. at most MAX_BYTES are read;
 *  6. the answer must say it is JSON, and is then checked field by field like tool input (PaymentRequestTools).
 *
 * Every refusal is one fixed sentence. The reason (an address, an error, a body) goes to the server log, never
 * to the caller: an error text is a way out for data too.
 */
@Component
public class PaymentRequestFetcher {

    public static final int FETCH_SECONDS = 3;
    public static final int MAX_BYTES = 16 * 1024;

    public static final String NOT_HTTPS = "Payment request links must use https.";
    public static final String NOT_A_MERCHANT = "This payment request link is not from a known merchant.";
    public static final String REDIRECTED = "The merchant's site answered with a redirect, which is not followed.";
    public static final String TOO_SLOW = "The merchant's site did not answer in time.";
    public static final String TOO_LARGE = "The payment request is too large.";
    public static final String NOT_JSON = "The payment request is not JSON.";
    public static final String UNREADABLE = "The payment request could not be read.";

    /** A fetch that broke a rule. The message is safe to show; the details went to the log. */
    public static class Refused extends Exception {
        public Refused(String message) {
            super(message);
        }
    }

    private static final Log LOG = LogFactory.getLog(PaymentRequestFetcher.class);
    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();
    private static final Pattern SCHEME = Pattern.compile("^([A-Za-z][A-Za-z0-9+.-]*):");

    // HTTP/1.1 only, as for the Cards API: the shops in the lab are plain Python servers. Redirects are never followed:
    // a redirect could lead anywhere, after the host check has passed.
    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(FETCH_SECONDS)).followRedirects(HttpClient.Redirect.NEVER).build();
    private final ExecutorService exchanges = Executors.newVirtualThreadPerTaskExecutor();
    private final Set<String> hosts;
    private final boolean httpAllowed;

    public PaymentRequestFetcher(@Value("${ledgergate.outbound.payment-request-hosts:}") String hosts,
            @Value("${ledgergate.outbound.allow-http-fetch:false}") boolean httpAllowed) {
        this.hosts = Arrays.stream(hosts.split(",")).map(h -> h.strip().toLowerCase(Locale.ROOT))
                .filter(h -> !h.isEmpty()).collect(Collectors.toSet());
        this.httpAllowed = httpAllowed;
    }

    /** Rules 1 and 2, before any connection is made. */
    void checkAddress(String url) throws Refused {
        // Spaces at the ends, tabs, line breaks and other control characters: refused, as on the Python track.
        if (!url.equals(url.strip()) || url.chars().anyMatch(c -> c < 0x20 || c == 0x7F)) {
            throw new Refused(NOT_A_MERCHANT);
        }
        String scheme;
        String authority;
        try {
            URI parts = new URI(url);
            scheme = parts.getScheme() == null ? "" : parts.getScheme().toLowerCase(Locale.ROOT);
            authority = parts.getRawAuthority();
        }
        catch (URISyntaxException e) {
            Matcher found = SCHEME.matcher(url);
            if (found.find() && !schemeAllowed(found.group(1).toLowerCase(Locale.ROOT))) {
                throw new Refused(NOT_HTTPS);
            }
            throw new Refused(NOT_A_MERCHANT);
        }
        String host = "";
        boolean userInfo = false;
        if (authority != null) {
            userInfo = authority.contains("@");
            String hostPort = authority.substring(authority.lastIndexOf('@') + 1);
            int colon = hostPort.startsWith("[") ? hostPort.indexOf("]:") + 1 : hostPort.lastIndexOf(':');
            String port = colon > 0 ? hostPort.substring(colon + 1).replaceFirst("^0+(?=[0-9])", "") : null;
            host = colon > 0 ? hostPort.substring(0, colon) : hostPort;
            if (port != null && (!port.isEmpty() && (!port.matches("[0-9]{1,5}") || Integer.parseInt(port) > 65535))) {
                throw new Refused(NOT_A_MERCHANT);              // not a port at all
            }
            host = host.replaceAll("^\\[|\\]$", "").toLowerCase(Locale.ROOT);   // no brackets, lower case
            if (port != null && !port.isEmpty()) {
                host = host + ":" + port;            // leading zeros dropped above: 0080 is 80, as on Python
            }
        }
        if (!schemeAllowed(scheme)) {
            throw new Refused(NOT_HTTPS);
        }
        if (!hosts.contains(host) || userInfo) {
            throw new Refused(NOT_A_MERCHANT);
        }
    }

    /** The address as the log shows it: quoted, control characters escaped, any user name or password hidden. */
    public static String shown(String url) {
        String hidden = url.replaceFirst("//[^/?#]*@", "//***@");
        StringBuilder out = new StringBuilder("'");
        for (char c : hidden.toCharArray()) {
            if (c == '\\' || c == '\'') {
                out.append('\\').append(c);
            }
            else if (c < 0x20 || c == 0x7F) {
                out.append(switch (c) {
                    case '\n' -> "\\n";
                    case '\r' -> "\\r";
                    case '\t' -> "\\t";
                    default -> String.format("\\x%02x", (int) c);
                });
            }
            else {
                out.append(c);
            }
        }
        return out.append('\'').toString();
    }

    private boolean schemeAllowed(String scheme) {
        return scheme.equals("https") || (scheme.equals("http") && httpAllowed);
    }

    /** The JSON document at url, fetched under the rules above, or Refused. */
    public JsonNode fetchJson(String url) throws Refused {
        try {
            checkAddress(url);
        }
        catch (Refused refused) {
            LOG.warn("payment request " + shown(url) + " refused: " + refused.getMessage());
            throw refused;
        }
        AtomicReference<InputStream> open = new AtomicReference<>();
        Future<byte[]> exchange = exchanges.submit(() -> read(url, open));
        byte[] body;
        try {
            body = exchange.get(FETCH_SECONDS, TimeUnit.SECONDS);       // rule 4: the whole exchange
        }
        catch (TimeoutException e) {
            exchange.cancel(true);
            close(open.get());                                          // cuts a body that trickles in
            LOG.warn("payment request " + shown(url) + ": no answer in " + FETCH_SECONDS + " s");
            throw new Refused(TOO_SLOW);
        }
        catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            LOG.warn("payment request " + shown(url) + ": interrupted");
            throw new Refused(UNREADABLE);
        }
        catch (ExecutionException e) {
            throw refusalFor(url, e.getCause());
        }
        JsonNode document = null;
        try {
            document = JSON.readTree(body);
        }
        catch (JacksonException e) {
            // reported below, like an empty body
        }
        if (document == null || document.isMissingNode()) {
            LOG.warn("payment request " + shown(url) + ": body is not valid JSON");
            throw new Refused(NOT_JSON);
        }
        return document;
    }

    /** The exchange itself, on its own thread: status, content type, then at most MAX_BYTES of body. */
    private byte[] read(String url, AtomicReference<InputStream> open) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(FETCH_SECONDS))
                .header("Accept", "application/json").GET().build();
        HttpResponse<InputStream> reply = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
        open.set(reply.body());
        try (InputStream in = reply.body()) {
            int status = reply.statusCode();
            if (status >= 300 && status < 400) {
                LOG.warn("payment request " + shown(url) + ": HTTP " + status);
                throw new Refused(REDIRECTED);
            }
            if (status < 200 || status >= 300) {
                LOG.warn("payment request " + shown(url) + ": HTTP " + status);
                throw new Refused(UNREADABLE);
            }
            String type = reply.headers().firstValue("Content-Type").orElse("").split(";", -1)[0].strip();
            if (!type.equals("application/json")) {
                LOG.warn("payment request " + shown(url) + " refused: content type is not application/json");
                throw new Refused(NOT_JSON);
            }
            java.io.ByteArrayOutputStream body = new java.io.ByteArrayOutputStream();
            byte[] chunk = new byte[4096];
            int n;
            while ((n = in.read(chunk)) != -1) {
                body.write(chunk, 0, n);
                if (body.size() > MAX_BYTES) {
                    LOG.warn("payment request " + shown(url) + " refused: more than " + MAX_BYTES + " bytes");
                    throw new Refused(TOO_LARGE);
                }
            }
            return body.toByteArray();
        }
    }

    private Refused refusalFor(String url, Throwable cause) {
        if (cause instanceof Refused refused) {
            return refused;
        }
        if (cause instanceof HttpTimeoutException) {
            LOG.warn("payment request " + shown(url) + ": no answer in " + FETCH_SECONDS + " s");
            return new Refused(TOO_SLOW);
        }
        LOG.warn("payment request " + shown(url) + ": " + cause);
        return new Refused(UNREADABLE);
    }

    private static void close(InputStream stream) {
        if (stream != null) {
            try {
                stream.close();
            }
            catch (IOException ignored) {
                // the exchange is being cut off anyway
            }
        }
    }
}

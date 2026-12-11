package labs.ledgergate.web;

import java.util.ArrayList;
import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Section 10.2: in production LedgerGate refuses to start on an unsafe setting. The bean throws in its
 * constructor, so the failure comes before the web server listens. A secret's value is never printed.
 */
@Component
public class ProductionSettings {

    static final int MIN_SECRET_LENGTH = 32;
    static final int MAX_REQUEST_STATE_TTL_SECONDS = 300;   // capstone F-3: a confirmation expires quickly (lecture 3.6)

    @Autowired
    public ProductionSettings(@Value("${ledgergate.env:development}") String env,
            @Value("${spring.ai.mcp.server.modern.request-state-secret:}") String secret,
            @Value("${ledgergate.auth.issuer}") String issuer,
            @Value("${ledgergate.auth.resource}") String resource,
            @Value("${ledgergate.outbound.allow-http-fetch:false}") String httpFetch,
            @Value("${LEDGERGATE_REQUEST_STATE_TTL_SECONDS:120}") String ttlSeconds) {
        this(problems(env, secret, issuer, resource, httpFetch, ttlSeconds));
    }

    /** Any problem stops the start; the rules that find them are the lab (problems below). */
    ProductionSettings(List<String> problems) {
        if (!problems.isEmpty()) {
            throw new IllegalStateException("LedgerGate will not start in production:\n  "
                    + String.join("\n  ", problems));
        }
    }

    public static List<String> problems(String env, String secret, String issuer, String resource) {
        return problems(env, secret, issuer, resource, "120");
    }

    public static List<String> problems(String env, String secret, String issuer, String resource,
            String ttlSeconds) {
        return problems(env, secret, issuer, resource, "", ttlSeconds);
    }

    /** httpFetch and ttlSeconds are the settings as written; ttl is the confirmation window (default 120). */
    public static List<String> problems(String env, String secret, String issuer, String resource,
            String httpFetch, String ttlSeconds) {
        List<String> found = new ArrayList<>();
        if (!"production".equalsIgnoreCase(env == null ? "" : env.trim())) {
            return found;
        }
        // Lab s10: one line per problem, naming the setting, never its value.
        if (secret == null || secret.length() < MIN_SECRET_LENGTH) {
            found.add("LEDGERGATE_REQUEST_STATE_SECRET is missing or shorter than " + MIN_SECRET_LENGTH
                    + " characters (set it, or put it in the file request-state in the secrets folder)");
        }
        if (issuer == null || !issuer.startsWith("https://")) {
            found.add("LEDGERGATE_AUTH_ISSUER must start with https://");
        }
        if (resource == null || !resource.startsWith("https://")) {
            found.add("LEDGERGATE_RESOURCE_URL must start with https://");
        }
        if (httpFetch != null && httpFetch.trim().equalsIgnoreCase("true")) {   // capstone F-4: lab sites only
            found.add("LEDGERGATE_ALLOW_HTTP_FETCH must not be true in production");
        }
        double ttl;
        try {
            ttl = Double.parseDouble(ttlSeconds == null || ttlSeconds.isBlank() ? "120" : ttlSeconds.trim());
        }
        catch (NumberFormatException e) {
            ttl = Double.POSITIVE_INFINITY;
        }
        if (!(ttl > 0 && ttl <= MAX_REQUEST_STATE_TTL_SECONDS)) {
            found.add("LEDGERGATE_REQUEST_STATE_TTL_SECONDS must be at most " + MAX_REQUEST_STATE_TTL_SECONDS
                    + " seconds");
        }
        return found;
    }
}

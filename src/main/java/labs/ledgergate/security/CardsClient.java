package labs.ledgergate.security;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.context.Context;
import io.opentelemetry.context.Scope;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import labs.ledgergate.bank.Card;
import labs.ledgergate.observe.Telemetry;

/**
 * Calling the Cards API for the signed-in user, with a token LedgerGate gets by token exchange (RFC 8693).
 * The user's token was issued for LedgerGate. The Cards API accepts only tokens issued for it, and LedgerGate
 * must not pass the user's token on (MCP authorization: no token passthrough). So LedgerGate asks Keycloak to
 * exchange it for a new token: same user, audience "cards-api", the one scope "cards:read".
 */
@Component
public class CardsClient {

    /** The exchange or the Cards API said no, or could not be reached. The reason is in the log. */
    public static class Unavailable extends Exception {
        Unavailable(String message, Throwable cause) {
            super(message, cause);
        }
    }

    static final String ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token";
    private static final Log LOG = LogFactory.getLog("ledgergate.cards");
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    // HTTP/1.1 only: the JDK client would otherwise offer an upgrade to HTTP/2 that the Cards API (a plain Python
    // server) and Keycloak in development mode answer badly on a reused connection.
    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(TIMEOUT).build();
    private final String tokenUrl;
    private final String cardsUrl;
    private final String issuer;
    private final String resource;
    private final String exchangeSecret;

    public CardsClient(@Value("${ledgergate.auth.token-url:}") String tokenUrl,
            @Value("${ledgergate.cards.url}") String cardsUrl, @Value("${ledgergate.auth.issuer}") String issuer,
            @Value("${ledgergate.auth.resource}") String resource,
            @Value("${ledgergate.auth.exchange-secret:}") String exchangeSecret) {
        this.tokenUrl = tokenUrl.isBlank() ? issuer + "/protocol/openid-connect/token" : tokenUrl;
        this.cardsUrl = cardsUrl;
        this.issuer = issuer;
        this.resource = resource;
        this.exchangeSecret = exchangeSecret;
    }

    /** The user's cards, read with a token made for the Cards API. */
    public List<Card> cardsFor(String userToken) throws Unavailable {
        return cardsFor(userToken, Context.current());
    }

    /** The same, with the outbound calls in the trace of the request that asked (Section 12.6). */
    public List<Card> cardsFor(String userToken, Context trace) throws Unavailable {
        try {
            String exchanged = JSON.readTree(send(exchangeRequest(userToken), trace)).path("access_token").asString();
            if (exchanged == null || exchanged.isEmpty()) {
                throw new IOException("the exchange answered without an access token");
            }
            HttpRequest cards = HttpRequest.newBuilder(URI.create(cardsUrl)).timeout(TIMEOUT)
                    .header("Authorization", "Bearer " + exchanged).build();
            List<Card> out = new ArrayList<>();
            for (JsonNode c : JSON.readTree(send(cards, trace)).path("cards")) {
                out.add(new Card(c.path("card_id").asString(), c.path("account_id").asString(),
                        c.path("type").asString(), c.path("last4").asString(), c.path("status").asString()));
            }
            return out;
        }
        catch (IOException | RuntimeException cause) {   // HTTP errors, no network, bad JSON: all the same to the caller
            LOG.error("The Cards service could not be used: " + cause);   // the reason, never a token
            throw new Unavailable("The Cards service could not be used", cause);
        }
        catch (InterruptedException cause) {
            Thread.currentThread().interrupt();
            throw new Unavailable("Interrupted", cause);
        }
    }

    /**
     * RFC 8693 2.1. LedgerGate's client ID is its own address (the one in the user's token audience), so the
     * credentials go in the form body: a client ID with colons cannot be put in HTTP Basic as it is.
     */
    HttpRequest exchangeRequest(String userToken) {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange");
        form.put("subject_token", userToken);
        form.put("subject_token_type", ACCESS_TOKEN);
        form.put("requested_token_type", ACCESS_TOKEN);
        form.put("audience", "cards-api");
        form.put("scope", "cards:read");
        form.put("client_id", resource);
        form.put("client_secret", exchangeSecret);
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(tokenUrl)).timeout(TIMEOUT)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form.entrySet().stream()
                        .map(e -> URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "="
                                + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
                        .collect(Collectors.joining("&"))));
        // Keycloak in development mode names itself after the address it is called by, and the tokens carry the
        // name clients use. Inside compose we call it by its service name, so we say which name the tokens carry.
        // The JDK client allows a Host header only because LedgerGateApplication sets
        // jdk.httpclient.allowRestrictedHeaders=host. With one fixed issuer name in production, this goes away.
        String issuerHost = URI.create(issuer).getRawAuthority();
        if (!URI.create(tokenUrl).getRawAuthority().equals(issuerHost)) {
            request.header("Host", issuerHost);
        }
        return request.build();
    }

    /**
     * Section 12.6: one CLIENT span per outbound call, and its trace context in the traceparent header, so the
     * service called (Keycloak, the Cards API) can join the same trace. No token or body goes on the span.
     */
    private String send(HttpRequest request, Context trace) throws IOException, InterruptedException {
        String method = request.method();
        String path = request.uri().getPath();
        // Named as the HTTP conventions ask: the method, then the path (both from a small, fixed set).
        Span span = Telemetry.outboundTracer().spanBuilder(method + " " + path).setSpanKind(SpanKind.CLIENT)
                .setParent(trace)
                .setAttribute("http.request.method", method)
                .setAttribute("server.address", request.uri().getHost())
                .setAttribute("url.path", path)
                .startSpan();
        boolean answered = false;           // an answer that was not a 200: error.type is its status, as on Python
        try (Scope scope = span.makeCurrent()) {
            HttpRequest.Builder traced = HttpRequest.newBuilder(request, (name, value) -> true);
            Telemetry.outboundPropagator().inject(Context.current(), traced, HttpRequest.Builder::header);
            HttpResponse<String> reply = http.send(traced.build(), HttpResponse.BodyHandlers.ofString());
            span.setAttribute("http.response.status_code", reply.statusCode());
            if (reply.statusCode() != 200) {
                answered = true;
                span.setAttribute("error.type", String.valueOf(reply.statusCode()));   // HTTP conventions: the status
                throw new IOException(path + " answered HTTP " + reply.statusCode());
            }
            return reply.body();
        }
        catch (IOException | InterruptedException | RuntimeException cause) {
            if (!answered) {
                span.setAttribute("error.type", cause.getClass().getSimpleName());
            }
            span.setStatus(StatusCode.ERROR);
            throw cause;
        }
        finally {
            span.end();
        }
    }
}

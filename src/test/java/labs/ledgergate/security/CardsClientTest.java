package labs.ledgergate.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import labs.ledgergate.bank.Card;

/** Calling the Cards API for the user (6.7): a token made by exchange goes out, the user's own never does. */
class CardsClientTest {

    private static final String USER_TOKEN = "the-user-token";
    private static final String ISSUER = "http://localhost:8180/realms/ledgergate";
    private static final String RESOURCE = "http://localhost:8080/mcp";

    private HttpServer server;
    private final Map<String, String> form = new HashMap<>();
    private final AtomicReference<String> exchangeHost = new AtomicReference<>();
    private final AtomicReference<String> cardsAuth = new AtomicReference<>();
    private int exchangeStatus = 200;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        com.sun.net.httpserver.HttpHandler token = exchange -> {
            exchangeHost.set(exchange.getRequestHeaders().getFirst("Host"));
            for (String pair : new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8).split("&")) {
                String[] kv = pair.split("=", 2);
                form.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8), URLDecoder.decode(kv[1], StandardCharsets.UTF_8));
            }
            reply(exchange, exchangeStatus, "{\"access_token\":\"the-exchanged-token\"}");
        };
        server.createContext("/token", token);
        server.createContext("/realms/ledgergate/protocol/openid-connect/token", token);
        server.createContext("/cards", exchange -> {
            cardsAuth.set(exchange.getRequestHeaders().getFirst("Authorization"));
            reply(exchange, 200, "{\"customer_id\":\"C-1004\",\"cards\":[{\"card_id\":\"K-3004\",\"customer_id\":\"C-1004\","
                    + "\"account_id\":\"A-2006\",\"type\":\"debit\",\"last4\":\"1234\",\"status\":\"active\"}]}");
        });
        server.start();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private static void reply(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    private String base() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @Test
    void theCardsApiGetsTheExchangedTokenNeverTheUsers() throws Exception {
        CardsClient client = new CardsClient(base() + "/token", base() + "/cards", ISSUER, RESOURCE, "s3cret");
        List<Card> cards = client.cardsFor(USER_TOKEN);
        assertEquals("Bearer the-exchanged-token", cardsAuth.get());
        assertEquals(List.of(new Card("K-3004", "A-2006", "debit", "1234", "active")), cards);
    }

    @Test
    void theExchangeAsksForTheCardsAudienceAndOneScope() throws Exception {
        new CardsClient(base() + "/token", base() + "/cards", ISSUER, RESOURCE, "s3cret").cardsFor(USER_TOKEN);
        assertEquals("urn:ietf:params:oauth:grant-type:token-exchange", form.get("grant_type"));
        assertEquals(USER_TOKEN, form.get("subject_token"));
        assertEquals("urn:ietf:params:oauth:token-type:access_token", form.get("subject_token_type"));
        assertEquals("urn:ietf:params:oauth:token-type:access_token", form.get("requested_token_type"));
        assertEquals("cards-api", form.get("audience"));
        assertEquals("cards:read", form.get("scope"));
        assertEquals(RESOURCE, form.get("client_id"));
        assertEquals("s3cret", form.get("client_secret"));
    }

    @Test
    void theIssuersNameGoesInTheHostHeaderWhenTheTokenUrlUsesAnother() throws Exception {
        new CardsClient(base() + "/token", base() + "/cards", ISSUER, RESOURCE, "s3cret").cardsFor(USER_TOKEN);
        assertEquals("localhost:8180", exchangeHost.get());
    }

    @Test
    void noHostHeaderIsSetWhenTheTokenUrlIsTheIssuersOwn() throws Exception {
        String issuer = base() + "/realms/ledgergate";
        new CardsClient("", base() + "/cards", issuer, RESOURCE, "s3cret").cardsFor(USER_TOKEN);
        assertEquals(base().substring("http://".length()), exchangeHost.get());   // the client's own Host
    }

    @Test
    void aRefusedExchangeMeansTheCardsServiceIsUnavailable() {
        exchangeStatus = 403;
        CardsClient client = new CardsClient(base() + "/token", base() + "/cards", ISSUER, RESOURCE, "wrong");
        assertThrows(CardsClient.Unavailable.class, () -> client.cardsFor(USER_TOKEN));
        assertNull(cardsAuth.get(), "the Cards API must not be called without an exchanged token");
    }

    @Test
    void aCardsApiThatCannotBeReachedMeansUnavailable() {
        CardsClient client = new CardsClient(base() + "/token", "http://127.0.0.1:1/cards", ISSUER, RESOURCE, "s");
        Exception e = assertThrows(CardsClient.Unavailable.class, () -> client.cardsFor(USER_TOKEN));
        assertFalse(String.valueOf(e.getMessage()).contains(USER_TOKEN));
        assertTrue(e.getMessage().startsWith("The Cards service"));
    }
}

package labs.ledgergate.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** When Keycloak's key set cannot be fetched, a good token is not called invalid: 503, and no challenge. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class KeysUnavailableTest {

    @LocalServerPort
    private int port;

    @DynamicPropertySource
    static void keys(DynamicPropertyRegistry registry) {
        registry.add("ledgergate.auth.issuer", () -> TestTokens.ISSUER);
        registry.add("ledgergate.auth.resource", () -> TestTokens.RESOURCE);
        registry.add("ledgergate.auth.jwks-url", () -> "http://127.0.0.1:1/certs");   // nothing listens on port 1
    }

    @Test
    void keysThatCannotBeFetchedGet503AndNoChallenge() throws Exception {
        HttpResponse<String> reply = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/mcp"))
                        .header("Authorization", "Bearer " + TestTokens.mint(Map.of()))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString("{}")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(503, reply.statusCode());
        assertTrue(reply.headers().firstValue("WWW-Authenticate").isEmpty());
        assertEquals("30", reply.headers().firstValue("Retry-After").orElse(""));
        assertEquals("{\"error\":\"temporarily_unavailable\",\"error_description\":"
                + "\"The keys to check access tokens cannot be fetched. Try again later.\"}", reply.body());
    }
    // Final pass (S04-B6): the header is read first, so a forged header is a 401 even while the keys cannot be fetched.
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"alg-none", "hs256", "no-kid"})
    void aForgedHeaderIsRefusedWithoutFetchingKeys(String forged) throws Exception {
        String token = switch (forged) {
            case "alg-none" -> TestTokens.unsigned();
            case "hs256" -> TestTokens.signedWithThePublicKey();
            default -> TestTokens.mint(new com.nimbusds.jose.jwk.RSAKey.Builder(TestTokens.KEY).keyID(null).build(),
                    Map.of());
        };
        HttpResponse<String> reply = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/mcp"))
                        .header("Authorization", "Bearer " + token)
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString("{}")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(401, reply.statusCode());
        assertTrue(reply.headers().firstValue("WWW-Authenticate").orElse("").contains("invalid_token"));
    }

    @Test
    void anUnknownKeyIsRefusedWhenTheKeysAreCachedButCannotBeRefreshed() throws Exception {
        java.util.concurrent.atomic.AtomicBoolean down = new java.util.concurrent.atomic.AtomicBoolean();
        java.security.Key published = TestTokens.KEY.toPublicKey();
        com.nimbusds.jose.proc.JWSKeySelector<com.nimbusds.jose.proc.SecurityContext> keys = (header, context) -> {
            if (down.get()) {
                throw new com.nimbusds.jose.KeySourceException("Couldn't retrieve remote JWK set");
            }
            return java.util.List.of(published);
        };
        var selector = SecurityConfig.headerFirst(keys);
        var header = new com.nimbusds.jose.JWSHeader.Builder(com.nimbusds.jose.JWSAlgorithm.RS256).keyID("rotated")
                .build();
        assertThrows(com.nimbusds.jose.KeySourceException.class, () -> {
            down.set(true);
            SecurityConfig.headerFirst(keys).selectJWSKeys(header, null);   // never fetched: our failure, a 503
        });
        down.set(false);
        assertEquals(1, selector.selectJWSKeys(header, null).size());      // the key set is now cached
        down.set(true);                                                    // Keycloak goes away
        assertTrue(selector.selectJWSKeys(header, null).isEmpty());        // the token's fault: a 401
    }
}

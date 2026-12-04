package labs.ledgergate.security;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;

/**
 * Test tokens. A key made here stands in for Keycloak's: a small local web server publishes its public half as a
 * key set, the server fetches it like Keycloak's, and mint() signs tokens with the private half.
 */
public final class TestTokens {

    public static final String ISSUER = "http://localhost:8180/realms/ledgergate";
    public static final String RESOURCE = "http://localhost:8080/mcp";
    public static final String DARA = "0d000000-0000-4000-8000-000000001004";   // the realm's user for C-1004
    public static final String ADA = "0d000000-0000-4000-8000-000000001001";
    public static final RSAKey KEY = generate("test-key");
    public static final RSAKey OTHER_KEY = generate("test-key");                // nobody published this one
    private static String keySetUrl;

    private TestTokens() {
    }

    private static RSAKey generate(String kid) {
        try {
            return new RSAKeyGenerator(2048).keyID(kid).generate();
        }
        catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Serve the key set on a free local port, for the whole test run, and return its address. */
    public static synchronized String publishKeys() {
        if (keySetUrl == null) {
            try {
                byte[] body = new JWKSet(KEY.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);
                HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
                server.createContext("/certs", exchange -> {
                    exchange.getResponseHeaders().add("Content-Type", "application/json");
                    exchange.sendResponseHeaders(200, body.length);
                    try (OutputStream out = exchange.getResponseBody()) {
                        out.write(body);
                    }
                });
                server.start();
                keySetUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/certs";
            }
            catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
        return keySetUrl;
    }

    /** A token like Keycloak's for LedgerGate. Pass a claim to change it, or null to leave it out. */
    public static String mint(Map<String, Object> changes) {
        return mint(KEY, changes);
    }

    public static String mint(RSAKey key, Map<String, Object> changes) {
        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(),
                    claims(changes));
            jwt.sign(new RSASSASigner(key));
            return jwt.serialize();
        }
        catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The same claims signed with a shared secret (HS256) instead of Keycloak's key. */
    public static String mintHs256(String secret) {
        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).keyID("test-key").build(),
                    claims(Map.of()));
            jwt.sign(new MACSigner(secret.getBytes(StandardCharsets.UTF_8)));
            return jwt.serialize();
        }
        catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    /** alg "none": a token with no signature at all. */
    public static String unsigned() {
        return new PlainJWT(claims(Map.of())).serialize();
    }

    /** HS256 with Keycloak's PUBLIC key (PEM) as the shared secret: the classic algorithm-confusion attack. */
    public static String signedWithThePublicKey() {
        try {
            String pem = "-----BEGIN PUBLIC KEY-----\n"
                    + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                            .encodeToString(KEY.toRSAPublicKey().getEncoded())
                    + "\n-----END PUBLIC KEY-----\n";
            return mintHs256(pem);
        }
        catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    private static JWTClaimsSet claims(Map<String, Object> changes) {
        long now = Instant.now().getEpochSecond();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("iss", ISSUER);
        body.put("aud", RESOURCE);
        body.put("sub", DARA);
        body.put("azp", "ledgergate-lab");
        body.put("scope", "ledgergate");
        body.put("customer_id", "C-1004");
        body.put("iat", now);
        body.put("exp", now + 300);
        body.putAll(changes);
        if (changes.get("exp") instanceof Long exp && !changes.containsKey("iat")) {
            body.put("iat", exp - 300);   // a token issued before it expired, as Keycloak's are
        }
        JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder();
        body.forEach((name, value) -> {
            if (value instanceof Long seconds && (name.equals("iat") || name.equals("exp"))) {
                builder.claim(name, new Date(seconds * 1000));
            }
            else if (value != null) {
                builder.claim(name, value);
            }
        });
        return builder.build();
    }
}

import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.math.BigInteger;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Lab s07 helper: a machine signs in to LedgerGate with the OAuth client credentials grant (no user), then calls tools.
 *
 *     java labs/s07/Sync.java                           the company's ledger sync: private_key_jwt
 *     java labs/s07/Sync.java --client bank-reconciler  the bank's own job: a client secret, no customer
 *
 * Steps (MCP 2026-07-28, OAuth client credentials extension):
 *   1. a key pair for the client (made once, kept in .secrets/) and its public key set in client-site/jwks/;
 *   2. the server's metadata (RFC 9728), then its authorization server's metadata (RFC 8414);
 *   3. a signed client assertion whose audience is the authorization server's issuer (RFC 7523, RFC 10070),
 *      or, for the reconciler, the client secret in the request body;
 *   4. the token request (client_credentials, "resource", "scope");
 *   5. server/discover, to see the extension advertised; then tools/call.
 * It never prints a token and never asks for more scope: a machine has no user to ask. JDK only.
 * LEDGERGATE_URL sets the server address (default: http://localhost:$LEDGERGATE_PORT, from .env, else 8080); run it from the repository root.
 * BANK_RECONCILER_SECRET comes from the environment, or from .env. Test values exist only in this lab.
 */
public class Sync {

    static final String CLIENT = "tidewater-ledger-sync";
    static final String RECONCILER = "bank-reconciler";
    static final Path KEY_FILE = Path.of(".secrets", CLIENT + ".pem");
    static final Path JWKS_FILE = Path.of("client-site", "jwks", CLIENT + ".json");
    static final String JWKS_URL = "http://client-site/jwks/" + CLIENT + ".json";
    static final String CUSTOMER = "C-2001";
    static final HttpClient HTTP = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();

    record Reply(int status, HttpHeaders headers, String body) {
    }

    public static void main(String[] args) throws Exception {
        System.setOut(new PrintStream(new FileOutputStream(FileDescriptor.out), true, StandardCharsets.UTF_8));
        String client = CLIENT;
        for (int i = 0; i < args.length; i++) {
            if (args[i].equals("--client") && i + 1 < args.length) {
                client = args[++i];
            }
            else {
                fail("usage: java labs/s07/Sync.java [--client bank-reconciler]");
            }
        }
        if (!client.equals(CLIENT) && !client.equals(RECONCILER)) {
            fail("clients: " + CLIENT + ", " + RECONCILER);
        }
        boolean reconciler = client.equals(RECONCILER);
        String serverUrl = System.getenv().getOrDefault("LEDGERGATE_URL", "http://localhost:" + setting("LEDGERGATE_PORT", "8080"))
                .replaceAll("/+$", "");

        // 1. The key (the sync only).
        RSAPrivateCrtKey key = null;
        String kid = null;
        if (!reconciler) {
            if (!Files.exists(KEY_FILE)) {
                KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
                generator.initialize(2048);
                KeyPair pair = generator.generateKeyPair();
                Files.createDirectories(KEY_FILE.getParent());
                String pem = "-----BEGIN PRIVATE KEY-----\n" + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                        .encodeToString(pair.getPrivate().getEncoded()) + "\n-----END PRIVATE KEY-----\n";
                Files.writeString(KEY_FILE, pem);
                System.out.println("Made a new key pair; the private key stays in .secrets/");
            }
            key = readKey();
            RSAPublicKey publicKey = (RSAPublicKey) KeyFactory.getInstance("RSA")
                    .generatePublic(new RSAPublicKeySpec(key.getModulus(), key.getPublicExponent()));
            String n = b64(unsigned(publicKey.getModulus()));
            String e = b64(unsigned(publicKey.getPublicExponent()));
            // RFC 7638: the thumbprint of the required members in alphabetical order, so a new key has a new kid.
            kid = b64(MessageDigest.getInstance("SHA-256").digest(
                    ("{\"e\":\"" + e + "\",\"kty\":\"RSA\",\"n\":\"" + n + "\"}").getBytes(StandardCharsets.UTF_8)));
            Files.createDirectories(JWKS_FILE.getParent());
            Files.writeString(JWKS_FILE, "{\"keys\":[{\"kty\":\"RSA\",\"use\":\"sig\",\"alg\":\"RS256\",\"kid\":\"" + kid
                    + "\",\"n\":\"" + n + "\",\"e\":\"" + e + "\"}]}\n");
            System.out.println("Public key published at " + JWKS_URL + " (kid " + kid.substring(0, 8) + "\u2026)");
        }

        // 2. Discovery.
        Map<String, Object> resource = getJson(serverUrl + "/.well-known/oauth-protected-resource/mcp");
        String issuer = (String) Json.list(resource.get("authorization_servers")).get(0);
        URI parts = URI.create(issuer);
        String origin = parts.getScheme() + "://" + parts.getRawAuthority();
        String path = parts.getRawPath().replaceAll("/+$", "");
        Map<String, Object> server = null;
        for (String url : List.of(origin + "/.well-known/oauth-authorization-server" + path,
                origin + "/.well-known/openid-configuration" + path, origin + path + "/.well-known/openid-configuration")) {
            Reply reply = send(HttpRequest.newBuilder(URI.create(url)).build());
            if (reply.status() == 200) {
                server = Json.map(Json.read(reply.body()));
                break;
            }
        }
        if (server == null || !issuer.equals(server.get("issuer"))) {
            fail("No authorization server metadata for " + issuer);
        }
        System.out.println("Authorization server: " + issuer);
        List<Object> methods = Json.list(server.get("token_endpoint_auth_methods_supported"));
        if (!methods.contains("private_key_jwt")) {
            fail(issuer + " does not list private_key_jwt in token_endpoint_auth_methods_supported");
        }
        System.out.println("It accepts private_key_jwt: yes");

        // 3. The client's proof.
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "client_credentials");
        if (reconciler) {
            String secret = setting("BANK_RECONCILER_SECRET", "");
            if (secret.isEmpty()) {
                fail("BANK_RECONCILER_SECRET is not set (copy .env.example to .env)");
            }
            form.put("client_id", RECONCILER);
            form.put("client_secret", secret);
            System.out.println("Client secret: sent in the request body (client_secret_post)");
        }
        else {
            long now = Instant.now().getEpochSecond();
            Map<String, Object> header = new LinkedHashMap<>();
            header.put("alg", "RS256");
            header.put("typ", "JWT");
            header.put("kid", kid);
            Map<String, Object> claims = new LinkedHashMap<>();
            claims.put("iss", CLIENT);
            claims.put("sub", CLIENT);
            claims.put("aud", issuer);   // the issuer, not the token endpoint (RFC 10070)
            claims.put("jti", UUID.randomUUID().toString());
            claims.put("iat", now);
            claims.put("exp", now + 60);
            String signingInput = b64(Json.write(header).getBytes(StandardCharsets.UTF_8)) + "."
                    + b64(Json.write(claims).getBytes(StandardCharsets.UTF_8));
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(key);
            signature.update(signingInput.getBytes(StandardCharsets.US_ASCII));
            form.put("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
            form.put("client_assertion", signingInput + "." + b64(signature.sign()));
            System.out.println("Client assertion: iss=sub=" + CLIENT + ", aud=" + issuer + ", expires in 60 s");
        }

        // 4. The token request.
        form.put("resource", (String) resource.get("resource"));
        form.put("scope", "ledgergate accounts:read");
        String tokenEndpoint = (String) server.get("token_endpoint");
        Reply tokenReply = send(HttpRequest.newBuilder(URI.create(tokenEndpoint))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(formEncode(form))).build());
        System.out.println("POST " + tokenEndpoint + " -> " + tokenReply.status());
        if (tokenReply.status() != 200) {
            fail("Token request failed: " + oneLine(tokenReply.body()));
        }
        String token = (String) Json.map(Json.read(tokenReply.body())).get("access_token");
        Map<String, Object> payload = Json.map(Json.read(new String(
                Base64.getUrlDecoder().decode(token.split("\\.")[1]), StandardCharsets.UTF_8)));
        Object aud = payload.get("aud");
        String audText = aud instanceof List<?> l ? l.stream().map(String::valueOf).collect(Collectors.joining(",")) : String.valueOf(aud);
        Object customer = payload.get("customer_id");
        System.out.println("Token for client " + payload.get("azp") + ": sub " + payload.get("sub") + ", aud " + audText
                + ", scope " + payload.get("scope") + ", customer_id " + (customer == null ? "(none)" : customer));

        // 5. What the server says about itself, then the tools.
        String mcp = serverUrl + "/mcp";
        Reply discover = mcp(mcp, token, "server/discover", null, Map.of());
        Map<String, Object> discovered = Json.map(Json.map(Json.map(Json.read(discover.body())).get("result")).get("capabilities"));
        String extensions = String.join(", ", Json.map(discovered.get("extensions")).keySet());
        System.out.println("server/discover -> " + discover.status() + "; extensions: " + extensions);

        if (reconciler) {
            Reply reply = mcp(mcp, token, "tools/call", "list_accounts", Map.of("customer_id", CUSTOMER));
            System.out.println("tools/call list_accounts " + CUSTOMER + " -> " + reply.status());
            show(reply, false);
            return;
        }
        Reply list = mcp(mcp, token, "tools/call", "list_transactions", Map.of("account_id", "A-2101"));
        System.out.println("tools/call list_transactions A-2101 -> " + list.status());
        show(list, true);

        Map<String, Object> payment = new LinkedHashMap<>();
        payment.put("customer_id", CUSTOMER);
        payment.put("from_account_id", "A-2101");
        payment.put("to_account_id", "A-2102");
        payment.put("amount", "25.00");
        payment.put("reference", "test");
        payment.put("idempotency_key", "s07-" + UUID.randomUUID().toString().substring(0, 12));
        Reply pay = mcp(mcp, token, "tools/call", "make_payment", payment);
        System.out.println("tools/call make_payment -> " + pay.status());
        String challenge = pay.headers().firstValue("WWW-Authenticate").orElse(null);
        if (pay.status() == 403 && challenge != null) {
            Map<String, String> params = challengeParams(challenge);
            System.out.println("  WWW-Authenticate: error=" + params.get("error") + ", scope=\"" + params.get("scope") + "\"");
        }
        System.out.println("No payment: this client is not allowed the payments scope.");   // no step-up: no user to ask
    }

    // ---- what the tools answered ----

    static void show(Reply reply, boolean transactions) {
        if (reply.status() != 200) {
            return;
        }
        Map<String, Object> result = Json.map(Json.map(Json.read(reply.body())).get("result"));
        if (Boolean.TRUE.equals(result.get("isError"))) {
            String text = Json.list(result.get("content")).stream().map(c -> String.valueOf(Json.map(c).getOrDefault("text", "")))
                    .collect(Collectors.joining(" ")).strip();   // Spring AI ends a tool error's text with a line break
            System.out.println("  tool error: " + text);
            return;
        }
        Map<String, Object> content = Json.map(result.get("structuredContent"));
        if (transactions) {
            for (Object t : Json.list(content.get("transactions"))) {
                Map<String, Object> row = Json.map(t);
                System.out.println("  " + row.get("booked_on") + " " + row.get("description") + " " + row.get("amount") + " "
                        + row.get("currency"));
            }
        }
    }

    // ---- HTTP and small helpers ----

    static Reply mcp(String url, String token, String method, String tool, Map<String, Object> arguments) {
        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("io.modelcontextprotocol/protocolVersion", "2026-07-28");
        meta.put("io.modelcontextprotocol/clientInfo", Map.of("name", "lab-s07-sync", "version", "1.0.0"));
        meta.put("io.modelcontextprotocol/clientCapabilities", Map.of());
        Map<String, Object> params = new LinkedHashMap<>();
        if (tool != null) {
            params.put("name", tool);
            params.put("arguments", arguments);
        }
        params.put("_meta", meta);
        Map<String, Object> message = new LinkedHashMap<>();
        message.put("jsonrpc", "2.0");
        message.put("id", 1);
        message.put("method", method);
        message.put("params", params);
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url))
                .header("Content-Type", "application/json").header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2026-07-28").header("Mcp-Method", method)
                .header("Authorization", "Bearer " + token).POST(HttpRequest.BodyPublishers.ofString(Json.write(message)));
        if (tool != null) {
            request.header("Mcp-Name", tool);
        }
        return send(request.build());
    }

    static Map<String, Object> getJson(String url) {
        Reply reply = send(HttpRequest.newBuilder(URI.create(url)).build());
        if (reply.status() != 200) {
            fail("No metadata at " + url + " (HTTP " + reply.status() + ")");
        }
        return Json.map(Json.read(reply.body()));
    }

    static Reply send(HttpRequest request) {
        try {
            HttpResponse<String> reply = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
            return new Reply(reply.statusCode(), reply.headers(), reply.body());
        }
        catch (Exception e) {   // refused, unknown host, timeout: one line, not a stack trace
            fail("Cannot reach " + request.uri() + ": " + e);
            return null;
        }
    }

    static RSAPrivateCrtKey readKey() throws Exception {
        String pem = Files.readString(KEY_FILE).replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
        return (RSAPrivateCrtKey) KeyFactory.getInstance("RSA")
                .generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(pem)));
    }

    /** A setting from the environment, else from the .env file next to compose.yaml, else the default. */
    static String setting(String name, String fallback) throws IOException {
        String value = System.getenv(name);
        if ((value == null || value.isEmpty()) && Files.exists(Path.of(".env"))) {
            for (String line : Files.readAllLines(Path.of(".env"))) {
                if (line.startsWith(name + "=")) {
                    value = line.substring(name.length() + 1).strip();
                }
            }
        }
        return value == null || value.isEmpty() ? fallback : value;
    }

    /** The parameters of a Bearer WWW-Authenticate header, names in lower case. */
    static Map<String, String> challengeParams(String header) {
        Map<String, String> out = new HashMap<>();
        Matcher m = Pattern.compile("([A-Za-z_]+)=\"([^\"]*)\"").matcher(header);
        while (m.find()) {
            out.put(m.group(1).toLowerCase(), m.group(2));
        }
        return out;
    }

    static byte[] unsigned(BigInteger value) {
        byte[] bytes = value.toByteArray();
        return bytes.length > 1 && bytes[0] == 0 ? Arrays.copyOfRange(bytes, 1, bytes.length) : bytes;
    }

    static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static String formEncode(Map<String, String> data) {
        return data.entrySet().stream().map(e -> URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "="
                + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8)).collect(Collectors.joining("&"));
    }

    static String oneLine(String text) {
        String line = text.replaceAll("\\s+", " ").strip();
        return line.length() > 200 ? line.substring(0, 200) + "..." : line;
    }

    static void fail(String message) {
        System.err.println(message);
        System.exit(1);
    }

    /** Just enough JSON for these documents: objects, arrays, strings, numbers, true, false, null. */
    static final class Json {
        private final String text;
        private int at;

        private Json(String text) {
            this.text = text;
        }

        static Object read(String text) {
            try {
                Json in = new Json(text);
                Object value = in.value();
                in.space();
                if (in.at != text.length()) {
                    throw new IllegalStateException("extra text");
                }
                return value;
            }
            catch (RuntimeException e) {
                fail("Not JSON: " + (text.length() > 80 ? text.substring(0, 80) + "..." : text));
                return null;
            }
        }

        @SuppressWarnings("unchecked")
        static Map<String, Object> map(Object value) {
            return value instanceof Map<?, ?> m ? (Map<String, Object>) m : new LinkedHashMap<>();
        }

        @SuppressWarnings("unchecked")
        static List<Object> list(Object value) {
            return value instanceof List<?> l ? (List<Object>) l : List.of();
        }

        /** Compact, ASCII only, keys in the order they were read: as Python's json.dumps(separators=(",", ":")). */
        static String write(Object value) {
            StringBuilder out = new StringBuilder();
            write(value, out);
            return out.toString();
        }

        private static void write(Object value, StringBuilder out) {
            if (value instanceof Map<?, ?> m) {
                out.append('{');
                String comma = "";
                for (Map.Entry<?, ?> e : m.entrySet()) {
                    out.append(comma);
                    write(String.valueOf(e.getKey()), out);
                    out.append(':');
                    write(e.getValue(), out);
                    comma = ",";
                }
                out.append('}');
            }
            else if (value instanceof List<?> l) {
                out.append('[');
                String comma = "";
                for (Object item : l) {
                    out.append(comma);
                    write(item, out);
                    comma = ",";
                }
                out.append(']');
            }
            else if (value instanceof String s) {
                out.append('"');
                for (char c : s.toCharArray()) {
                    switch (c) {
                        case '"' -> out.append("\\\"");
                        case '\\' -> out.append("\\\\");
                        case '\n' -> out.append("\\n");
                        case '\r' -> out.append("\\r");
                        case '\t' -> out.append("\\t");
                        default -> out.append(c < 0x20 || c > 0x7e ? String.format("\\u%04x", (int) c) : String.valueOf(c));
                    }
                }
                out.append('"');
            }
            else {
                out.append(value);   // numbers, true, false, null
            }
        }

        private void space() {
            while (at < text.length() && Character.isWhitespace(text.charAt(at))) {
                at++;
            }
        }

        private Object value() {
            space();
            char c = text.charAt(at);
            if (c == '{') {
                Map<String, Object> out = new LinkedHashMap<>();
                at++;
                space();
                if (take('}')) {
                    return out;
                }
                do {
                    space();
                    String key = string();
                    space();
                    expect(':');
                    out.put(key, value());
                    space();
                } while (take(','));
                expect('}');
                return out;
            }
            if (c == '[') {
                List<Object> out = new ArrayList<>();
                at++;
                space();
                if (take(']')) {
                    return out;
                }
                do {
                    out.add(value());
                    space();
                } while (take(','));
                expect(']');
                return out;
            }
            if (c == '"') {
                return string();
            }
            int start = at;
            while (at < text.length() && ",}] \n\r\t".indexOf(text.charAt(at)) < 0) {
                at++;
            }
            String word = text.substring(start, at);
            return switch (word) {
                case "true" -> Boolean.TRUE;
                case "false" -> Boolean.FALSE;
                case "null" -> null;
                default -> word.matches("-?[0-9]+") ? (Object) Long.valueOf(word) : (Object) Double.valueOf(word);
            };
        }

        private String string() {
            expect('"');
            StringBuilder out = new StringBuilder();
            while (text.charAt(at) != '"') {
                char c = text.charAt(at++);
                if (c != '\\') {
                    out.append(c);
                    continue;
                }
                char e = text.charAt(at++);
                switch (e) {
                    case 'n' -> out.append('\n');
                    case 'r' -> out.append('\r');
                    case 't' -> out.append('\t');
                    case 'b' -> out.append('\b');
                    case 'f' -> out.append('\f');
                    case 'u' -> {
                        out.append((char) Integer.parseInt(text.substring(at, at + 4), 16));
                        at += 4;
                    }
                    default -> out.append(e);   // " \ /
                }
            }
            at++;
            return out.toString();
        }

        private boolean take(char c) {
            if (at < text.length() && text.charAt(at) == c) {
                at++;
                return true;
            }
            return false;
        }

        private void expect(char c) {
            if (!take(c)) {
                throw new IllegalStateException("expected " + c);
            }
        }
    }
}

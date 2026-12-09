import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Lab s07 helper: sign in to LedgerGate through a company's own identity provider, like an MCP client would.
 *
 *     java labs/s07/CorpSignin.java femi@tidewater.example           Femi signs in through Tidewater
 *     java labs/s07/CorpSignin.java femi@tidewater.example --pay     ... and asks for a payment
 *     java labs/s07/CorpSignin.java dara@example.com                 Dara signs in on the bank's own page
 *     java labs/s07/CorpSignin.java offboard femi                    Tidewater's administrator disables Femi
 *     java labs/s07/CorpSignin.java onboard femi                     ... and enables Femi again
 *     java labs/s07/CorpSignin.java reuse femi                       the token Femi got earlier, used again
 *
 * What it does (MCP 2026-07-28, authorization):
 *   1. reads LedgerGate's metadata (RFC 9728) and its authorization server's metadata (RFC 8414);
 *   2. decides the home identity provider from the e-mail's domain (idpHintFor, below);
 *   3. starts the authorization code flow with PKCE as client ledgergate-lab, with kc_idp_hint when there is one,
 *      and follows the redirects like a browser (Keycloak's cookies are marked Secure, so it keeps them by hand);
 *   4. signs in on the first login page: user name = the part before the @, password = <name>-local-only;
 *   5. checks iss (RFC 9207) and state, gets the token, and calls list_accounts (and make_payment with --pay).
 * It never prints a token; it saves the last one in .secrets/ for the "reuse" command. JDK only. LEDGERGATE_URL sets
 * the server address (default: http://localhost:$LEDGERGATE_PORT, from .env, else 8080); run it from the repository
 * root. The administrator commands use KEYCLOAK_ADMIN_USER and KEYCLOAK_ADMIN_PASSWORD from .env. Test users exist
 * only in this lab's realms.
 */
public class CorpSignin {

    static final String CLIENT_ID = "ledgergate-lab";
    static final String REDIRECT_URI = "http://127.0.0.1:8976/callback";
    // The companies the bank knows: the domain of their staff's e-mail addresses, and the bank's alias for their
    // identity provider. An administrator of the bank adds a company here; you do not need to change the map.
    static final Map<String, String> HOME_IDENTITY_PROVIDERS = Map.of("tidewater.example", "tidewater");

    /**
     * The alias of the identity provider this e-mail address belongs to, or null for the bank's own sign-in.
     *
     * LAB (section 7): the domain is the part after the LAST "@", in lower case, and it must be EQUAL to a domain
     * in HOME_IDENTITY_PROVIDERS. "Ends with" is not enough: evil-tidewater.example is another company.
     */
    static String idpHintFor(String email) {
        // TODO(lab s07): decide the home identity provider from the e-mail's domain. Take the part after the LAST
        // "@", lower-case it, and look it up in HOME_IDENTITY_PROVIDERS (an exact match, never "ends with").
        // Return null when there is no "@" or the domain is not in the map.
        return null;
    }

    static final HttpClient HTTP = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
    static final SecureRandom RANDOM = new SecureRandom();

    record Reply(int status, HttpHeaders headers, String body) {
        String header(String name) {
            return headers.firstValue(name).orElse(null);
        }
    }

    public static void main(String[] args) throws Exception {
        System.setOut(new PrintStream(new FileOutputStream(FileDescriptor.out), true, StandardCharsets.UTF_8));
        if (args.length == 2 && (args[0].equals("offboard") || args[0].equals("onboard"))) {
            setEnabled(args[1], args[0].equals("onboard"));
        }
        else if (args.length == 2 && args[0].equals("reuse")) {
            reuse(args[1]);
        }
        else if ((args.length == 1 || args.length == 2) && args[0].contains("@") && (args.length == 1 || args[1].equals("--pay"))) {
            signIn(args[0], args.length == 2);
        }
        else {
            fail("usage: CorpSignin.java <email> [--pay] | offboard <user> | onboard <user> | reuse <user>");
        }
    }

    static String serverUrl() throws IOException {
        return System.getenv().getOrDefault("LEDGERGATE_URL", "http://localhost:" + setting("LEDGERGATE_PORT", "8080"))
                .replaceAll("/+$", "");
    }

    static void signIn(String email, boolean pay) throws Exception {
        String base = serverUrl();
        Map<String, Object> resource = getJson(base + "/.well-known/oauth-protected-resource/mcp");
        if (!(base + "/mcp").equals(resource.get("resource"))) {   // RFC 9728 3.3: is it about this server?
            fail("The metadata is for another resource: " + resource.get("resource"));
        }
        String issuer = (String) Json.list(resource.get("authorization_servers")).get(0);
        Map<String, Object> server = authorizationServer(issuer);
        System.out.println("Authorization server: " + issuer);
        if (!Json.list(server.get("code_challenge_methods_supported")).contains("S256")) {
            fail(issuer + " does not support PKCE with S256");
        }
        String alias = idpHintFor(email);
        System.out.println("Home identity provider for " + email + ": "
                + (alias != null ? alias : "none (the bank's own sign-in page)"));

        String verifier = random(48);
        String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        Map<String, String> query = new LinkedHashMap<>();
        query.put("response_type", "code");
        query.put("client_id", CLIENT_ID);
        query.put("redirect_uri", REDIRECT_URI);
        query.put("scope", "ledgergate accounts:read payments:write");
        query.put("state", random(16));
        query.put("code_challenge", challenge);
        query.put("code_challenge_method", "S256");
        query.put("resource", (String) resource.get("resource"));
        if (alias != null) {
            query.put("kc_idp_hint", alias);
        }
        String username = email.substring(0, email.lastIndexOf('@'));
        URI callbackUri = browserFlow(server.get("authorization_endpoint") + "?" + form(query), username);
        Map<String, String> callback = params(callbackUri);
        if (!issuer.equals(callback.get("iss")) || !query.get("state").equals(callback.get("state"))) {
            fail("Refused: the authorization response names another issuer or another state");
        }
        if (callback.containsKey("error")) {
            fail("The authorization server said " + callback.get("error") + ": " + callback.getOrDefault("error_description", ""));
        }
        Map<String, String> exchange = new LinkedHashMap<>();
        exchange.put("grant_type", "authorization_code");
        exchange.put("code", callback.get("code"));
        exchange.put("redirect_uri", REDIRECT_URI);
        exchange.put("client_id", CLIENT_ID);
        exchange.put("code_verifier", verifier);
        exchange.put("resource", (String) resource.get("resource"));
        String tokenEndpoint = (String) server.get("token_endpoint");
        Reply tokenReply = postForm(tokenEndpoint, exchange);
        System.out.println("POST " + tokenEndpoint + " -> " + tokenReply.status());
        if (tokenReply.status() != 200) {
            fail("Token request failed (HTTP " + tokenReply.status() + "): " + tokenReply.body());
        }
        String token = (String) Json.map(Json.read(tokenReply.body())).get("access_token");
        Map<String, Object> claims = claimsOf(token);
        Object customer = claims.get("customer_id");
        System.out.println("Signed in as " + email + ": customer_id " + (customer == null ? "(none)" : customer)
                + ", scope " + claims.get("scope"));
        Path saved = Path.of(".secrets", "last-token-" + username);
        Files.createDirectories(saved.getParent());
        Files.writeString(saved, token);

        listAccounts(token);
        if (pay) {
            Map<String, Object> arguments = new LinkedHashMap<>();
            arguments.put("customer_id", customer);
            arguments.put("from_account_id", "A-2101");
            arguments.put("to_account_id", "A-2102");
            arguments.put("amount", "25.00");
            arguments.put("reference", "Lab s07");
            arguments.put("idempotency_key", "s07-" + java.util.HexFormat.of().formatHex(randomBytes(6)));
            Reply reply = mcp(base, token, "make_payment", arguments, true);
            System.out.println("tools/call make_payment -> " + reply.status());
            Map<String, Object> result = Json.map(Json.map(reply.body().isBlank() ? Map.of() : Json.read(reply.body())).get("result"));
            if (reply.status() == 403) {
                Map<String, String> fields = challengeParams(reply.header("WWW-Authenticate"));
                System.out.println("  WWW-Authenticate: error=" + fields.get("error") + ", scope=\"" + fields.get("scope") + "\"");
            }
            else if (reply.status() == 200 && "input_required".equals(result.get("resultType"))) {
                Map<String, Object> confirm = Json.map(Json.map(result.get("inputRequests")).get("confirm"));
                System.out.println("  input-required: the bank asks " + Json.map(confirm.get("params")).get("message")
                        + " (not confirmed; no money moved)");
            }
        }
    }

    // ---- the browser, played by hand ----

    /** A cookie is kept by its name and path, as a browser would. */
    record CookieKey(String name, String path) {
    }

    /** Follow redirects with cookies kept by hand, sign in on the first login page; returns the redirect that carries the code. */
    static URI browserFlow(String start, String username) {
        Map<CookieKey, String> jar = new LinkedHashMap<>();
        String url = start;
        Map<String, String> data = null;
        boolean posted = false;
        for (int step = 0; step < 30; step++) {
            String path = URI.create(url).getRawPath();
            String cookie = jar.entrySet().stream().filter(e -> path.startsWith(e.getKey().path()))
                    .map(e -> e.getKey().name() + "=" + e.getValue()).collect(Collectors.joining("; "));
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url));
            if (!cookie.isEmpty()) {
                request.header("Cookie", cookie);
            }
            if (data != null) {
                request.header("Content-Type", "application/x-www-form-urlencoded")
                        .POST(HttpRequest.BodyPublishers.ofString(form(data)));
            }
            Reply reply = send(request.build());
            for (String line : reply.headers().allValues("Set-Cookie")) {
                String[] parts = line.split(";");
                String[] pair = parts[0].strip().split("=", 2);
                String cookiePath = "/";
                for (String part : parts) {
                    if (part.strip().toLowerCase(Locale.ROOT).startsWith("path=")) {
                        cookiePath = part.strip().substring(5);
                    }
                }
                CookieKey key = new CookieKey(pair[0], cookiePath);
                if (pair.length > 1 && !pair[1].isEmpty()) {
                    jar.put(key, pair[1]);
                }
                else {
                    jar.remove(key);
                }
            }
            data = null;
            if (reply.status() == 302 || reply.status() == 303) {
                url = URI.create(url).resolve(reply.header("Location")).toString();
                if (url.startsWith(REDIRECT_URI)) {
                    return URI.create(url);
                }
                continue;
            }
            Matcher form = Pattern.compile("<form[^>]*action=\"([^\"]+)\"").matcher(reply.body());
            if (reply.status() == 200 && form.find() && reply.body().contains("name=\"password\"")) {
                if (posted) {
                    String error = pageError(reply.body());
                    fail("The sign-in page said: " + (error != null ? error : "it asked for the password again"));
                }
                Matcher title = Pattern.compile("<title>(.*?)</title>", Pattern.DOTALL).matcher(reply.body());
                System.out.println("Sign-in page: " + (title.find() ? unescape(title.group(1)).strip() : "(no title)"));
                posted = true;
                url = URI.create(url).resolve(unescape(form.group(1))).toString();
                data = new LinkedHashMap<>();
                data.put("username", username);
                data.put("password", username + "-local-only");
                continue;
            }
            fail("Sign-in stopped on an unexpected page (HTTP " + reply.status() + ") at " + path);
        }
        fail("Sign-in: too many redirects");
        return null;
    }

    /** The error text a Keycloak login page shows, or null. */
    static String pageError(String page) {
        Matcher found = Pattern.compile("id=\"input-error\"[^>]*>\\s*(.*?)\\s*</span>", Pattern.DOTALL).matcher(page);
        if (!found.find()) {
            found = Pattern.compile("kc-feedback-text\"[^>]*>\\s*(.*?)\\s*</span>", Pattern.DOTALL).matcher(page);
            if (!found.find()) {
                return null;
            }
        }
        return unescape(found.group(1).replaceAll("<[^>]+>", "")).strip();
    }

    // ---- what the token may do ----

    static void listAccounts(String token) throws IOException {
        Object customer = claimsOf(token).get("customer_id");
        Map<String, Object> arguments = new LinkedHashMap<>();
        arguments.put("customer_id", customer);
        Reply reply = mcp(serverUrl(), token, "list_accounts", arguments, false);
        System.out.println("tools/call list_accounts -> " + reply.status());
        Map<String, Object> result = Json.map(Json.map(reply.body().isBlank() ? Map.of() : Json.read(reply.body())).get("result"));
        if (Boolean.TRUE.equals(result.get("isError"))) {
            System.out.println("  tool error: " + Json.list(result.get("content")).stream()
                    .map(c -> String.valueOf(Json.map(c).getOrDefault("text", ""))).collect(Collectors.joining(" ")).strip());
        }
        for (Object a : Json.list(Json.map(result.get("structuredContent")).get("accounts"))) {
            Map<String, Object> row = Json.map(a);
            System.out.println("  " + row.get("account_id") + " " + row.get("type") + " " + row.get("balance") + " "
                    + row.get("currency"));
        }
    }

    static Reply mcp(String base, String token, String tool, Map<String, Object> arguments, boolean elicitation) {
        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("io.modelcontextprotocol/protocolVersion", "2026-07-28");
        meta.put("io.modelcontextprotocol/clientInfo", Map.of("name", "lab-s07-corp-signin", "version", "1.0.0"));
        meta.put("io.modelcontextprotocol/clientCapabilities", elicitation ? Map.of("elicitation", Map.of("form", Map.of())) : Map.of());
        Map<String, Object> params = new LinkedHashMap<>();
        params.put("name", tool);
        params.put("arguments", arguments);
        params.put("_meta", meta);
        Map<String, Object> message = new LinkedHashMap<>();
        message.put("jsonrpc", "2.0");
        message.put("id", 1);
        message.put("method", "tools/call");
        message.put("params", params);
        return send(HttpRequest.newBuilder(URI.create(base + "/mcp"))
                .header("Content-Type", "application/json").header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2026-07-28").header("Mcp-Method", "tools/call").header("Mcp-Name", tool)
                .header("Authorization", "Bearer " + token).POST(HttpRequest.BodyPublishers.ofString(Json.write(message))).build());
    }

    static void reuse(String name) throws IOException {
        Path saved = Path.of(".secrets", "last-token-" + name);
        if (!Files.exists(saved)) {
            fail("No saved token for " + name + ": sign in first");
        }
        String token = Files.readString(saved).strip();
        Map<String, Object> claims = claimsOf(token);
        long now = Instant.now().getEpochSecond();
        long iat = ((Number) claims.get("iat")).longValue();
        long exp = ((Number) claims.get("exp")).longValue();
        System.out.println("Token issued " + (now - iat) + " s ago, expires in " + (exp - now) + " s");
        if (exp <= now) {
            Map<String, Object> arguments = new LinkedHashMap<>();
            arguments.put("customer_id", claims.get("customer_id"));
            Reply reply = mcp(serverUrl(), token, "list_accounts", arguments, false);
            System.out.println("tools/call list_accounts -> " + reply.status());
            System.out.println("The token has expired.");
            return;
        }
        listAccounts(token);
    }

    // ---- Tidewater's administrator ----

    static void setEnabled(String name, boolean enabled) throws IOException {
        String keycloak = "http://localhost:" + setting("KEYCLOAK_PORT", "8180");
        Map<String, String> login = new LinkedHashMap<>();
        login.put("grant_type", "password");
        login.put("client_id", "admin-cli");
        login.put("username", setting("KEYCLOAK_ADMIN_USER", "admin"));
        login.put("password", setting("KEYCLOAK_ADMIN_PASSWORD", ""));
        Reply tokenReply = postForm(keycloak + "/realms/master/protocol/openid-connect/token", login);
        if (tokenReply.status() != 200) {
            fail("The administrator could not sign in (HTTP " + tokenReply.status() + "); is KEYCLOAK_ADMIN_PASSWORD set in .env?");
        }
        String auth = "Bearer " + Json.map(Json.read(tokenReply.body())).get("access_token");
        Reply found = send(HttpRequest.newBuilder(URI.create(keycloak + "/admin/realms/tidewater/users?"
                + form(Map.of("username", name, "exact", "true")))).header("Authorization", auth).build());
        List<Object> users = found.status() == 200 ? Json.list(Json.read(found.body())) : List.of();
        if (users.isEmpty()) {
            fail("No user " + name + " in the tidewater realm");
        }
        String id = (String) Json.map(users.get(0)).get("id");
        Reply done = send(HttpRequest.newBuilder(URI.create(keycloak + "/admin/realms/tidewater/users/" + id))
                .header("Authorization", auth).header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString("{\"enabled\":" + enabled + "}")).build());
        System.out.println("Tidewater's administrator " + (enabled ? "enabled" : "disabled") + " " + name + " (HTTP " + done.status() + ")");
    }

    // ---- HTTP and small helpers ----

    static Map<String, Object> authorizationServer(String issuer) {
        URI parts = URI.create(issuer);
        String origin = parts.getScheme() + "://" + parts.getRawAuthority();
        String path = parts.getRawPath().replaceAll("/+$", "");
        for (String url : List.of(origin + "/.well-known/oauth-authorization-server" + path,
                origin + "/.well-known/openid-configuration" + path, origin + path + "/.well-known/openid-configuration")) {
            Reply reply = send(HttpRequest.newBuilder(URI.create(url)).build());
            if (reply.status() == 200) {
                Map<String, Object> server = Json.map(Json.read(reply.body()));
                if (!issuer.equals(server.get("issuer"))) {
                    fail(issuer + ": the metadata names another issuer");
                }
                return server;
            }
        }
        fail("No authorization server metadata for " + issuer);
        return null;
    }

    static Map<String, Object> getJson(String url) {
        Reply reply = send(HttpRequest.newBuilder(URI.create(url)).build());
        if (reply.status() != 200) {
            fail("No metadata at " + url + " (HTTP " + reply.status() + ")");
        }
        return Json.map(Json.read(reply.body()));
    }

    static Reply postForm(String url, Map<String, String> data) {
        return send(HttpRequest.newBuilder(URI.create(url)).header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form(data))).build());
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

    static Map<String, Object> claimsOf(String token) {
        return Json.map(Json.read(new String(Base64.getUrlDecoder().decode(token.split("\\.")[1]), StandardCharsets.UTF_8)));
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
        if (header != null) {
            Matcher m = Pattern.compile("([A-Za-z_]+)=\"([^\"]*)\"").matcher(header);
            while (m.find()) {
                out.put(m.group(1).toLowerCase(Locale.ROOT), m.group(2));
            }
        }
        return out;
    }

    static String form(Map<String, String> data) {
        return data.entrySet().stream().map(e -> URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "="
                + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8)).collect(Collectors.joining("&"));
    }

    static Map<String, String> params(URI uri) {
        Map<String, String> out = new HashMap<>();
        if (uri.getRawQuery() != null) {
            for (String pair : uri.getRawQuery().split("&")) {
                String[] kv = pair.split("=", 2);
                out.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8),
                        kv.length > 1 ? URLDecoder.decode(kv[1], StandardCharsets.UTF_8) : "");
            }
        }
        return out;
    }

    /** HTML character references, as far as a login page uses them. */
    static String unescape(String text) {
        Matcher m = Pattern.compile("&#(x?)([0-9a-fA-F]+);").matcher(text);
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            m.appendReplacement(out, Matcher.quoteReplacement(new String(Character.toChars(
                    Integer.parseInt(m.group(2), m.group(1).isEmpty() ? 10 : 16)))));
        }
        m.appendTail(out);
        return out.toString().replace("&quot;", "\"").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&");
    }

    static byte[] randomBytes(int count) {
        byte[] value = new byte[count];
        RANDOM.nextBytes(value);
        return value;
    }

    static String random(int bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes(bytes));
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

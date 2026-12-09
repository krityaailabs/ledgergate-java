import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Lab s06 helper: call one LedgerGate tool as a test user, and step up when the server asks for more scope.
 *
 *     java labs/s06/Connect.java                              Dara lists her accounts
 *     java labs/s06/Connect.java --tool make_payment          a payment: first a 403, then a step-up
 *     java labs/s06/Connect.java --user ada --tool get_account --args '{"account_id": "A-2001"}'
 *     java labs/s06/Connect.java --tool make_payment --replay-as ada
 *                                                             Ada sends Dara's confirmation (rejected)
 *     java labs/s06/Connect.java --tool make_payment --replay-without-scope
 *                                                             Dara retries without payments:write (rejected)
 *
 * Options: --user (ada, bram, chen, dara; default dara), --tool, --args (JSON), --scope (the scopes to start with;
 * default: the scope in the server's 401 challenge), --replay-as USER, --replay-without-scope.
 *
 * What it does, like an MCP client (MCP 2026-07-28, authorization):
 *   1. call the tool with no token; the 401 challenge names the metadata and the scope to start with;
 *   2. read the server's metadata (RFC 9728) and its authorization server's metadata (RFC 8414);
 *   3. sign in as the user (authorization code flow, PKCE S256, "resource") with the scopes it chose;
 *   4. call the tool. On a 403 "insufficient_scope": take the scope from the challenge, ask for the union of what
 *      it asked for before and what the challenge names, sign in again and retry (at most 2 step-ups);
 *   5. answer a payment's confirmation question with accept.
 * It prints one line per HTTP step with the status and the WWW-Authenticate header when there is one. It never
 * prints a token. JDK only. LEDGERGATE_URL sets the server address (default http://localhost:8080).
 * Test users and passwords exist only in this lab's Keycloak realm.
 */
public class Connect {

    static final String CLIENT_ID = "ledgergate-lab";                     // the bank's own client, set up in Keycloak
    static final String REDIRECT_URI = "http://127.0.0.1:8976/callback";   // in the client's registration; nothing listens
    static final int MAX_STEP_UPS = 2;                                    // the spec: retry a few times at most
    // Each test user's customer, and a payment between two of that customer's accounts.
    static final Map<String, List<String>> USERS = Map.of(
            "ada", List.of("C-1001", "A-2001", "A-2002"), "bram", List.of("C-1002", "A-2003", "A-2001"),
            "chen", List.of("C-1003", "A-2004", "A-2001"), "dara", List.of("C-1004", "A-2006", "A-2007"));
    static final HttpClient HTTP = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
    static final SecureRandom RANDOM = new SecureRandom();

    /** What came back: status, headers and the body text. */
    record Reply(int status, HttpHeaders headers, String body) {
        String header(String name) {
            return headers.firstValue(name).orElse(null);
        }
    }

    /** A tools/call answer: the status, the challenge's parameters and the JSON-RPC reply (empty if none). */
    record Call(int status, Map<String, String> params, Map<String, Object> body) {
    }

    /** One signed-in user, the scopes asked for so far, and the calls made with the token. */
    static final class Client {
        final String mcpUrl;
        final String user;
        Map<String, Object> resource;
        Map<String, Object> server;
        List<String> scopes = new ArrayList<>();
        String token;

        Client(String serverUrl, Map<String, Object> resource, Map<String, Object> server, String user) {
            this.mcpUrl = serverUrl + "/mcp";
            this.resource = resource;
            this.server = server;
            this.user = user;
        }

        void signIn(List<String> wanted) {
            scopes = new ArrayList<>(new LinkedHashSet<>(wanted));
            token = Connect.signIn(resource, server, user, String.join(" ", scopes));
        }

        Call post(String tool, Map<String, Object> arguments, Map<String, Object> extra, String label) {
            Map<String, Object> meta = new LinkedHashMap<>();
            meta.put("io.modelcontextprotocol/protocolVersion", "2026-07-28");
            meta.put("io.modelcontextprotocol/clientInfo", Map.of("name", "lab-s06-connect", "version", "1.0.0"));
            meta.put("io.modelcontextprotocol/clientCapabilities", Map.of("elicitation", Map.of("form", Map.of())));
            Map<String, Object> params = new LinkedHashMap<>();
            params.put("name", tool);
            params.put("arguments", arguments);
            params.put("_meta", meta);
            if (extra != null) {
                params.putAll(extra);
            }
            Map<String, Object> message = new LinkedHashMap<>();
            message.put("jsonrpc", "2.0");
            message.put("id", 1);
            message.put("method", "tools/call");
            message.put("params", params);
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(mcpUrl))
                    .header("Content-Type", "application/json").header("Accept", "application/json, text/event-stream")
                    .header("MCP-Protocol-Version", "2026-07-28").header("Mcp-Method", "tools/call")
                    .header("Mcp-Name", tool).POST(HttpRequest.BodyPublishers.ofString(Json.write(message)));
            if (token != null) {
                request.header("Authorization", "Bearer " + token);
            }
            Reply reply = send(request.build());
            String challenge = reply.header("WWW-Authenticate");
            System.out.println("POST /mcp tools/call " + tool + label + " -> " + reply.status()
                    + (challenge == null ? "" : "  WWW-Authenticate: " + challenge));
            Object body = reply.body().isBlank() ? Map.of() : Json.read(reply.body());
            return new Call(reply.status(), challengeParams(challenge), Json.map(body));
        }

        /** The step-up loop: on 403 insufficient_scope, ask for the union and try again (at most twice). */
        Call callWithStepUp(String tool, Map<String, Object> arguments) {
            for (int attempt = 0;; attempt++) {
                Call call = post(tool, arguments, null, "");
                if (call.status() != 403 || !"insufficient_scope".equals(call.params().get("error"))) {
                    return call;
                }
                if (attempt == MAX_STEP_UPS) {
                    fail("Still 403 after " + MAX_STEP_UPS + " step-ups: giving up");
                }
                List<String> needed = words(call.params().getOrDefault("scope", ""));
                List<String> wanted = new ArrayList<>(new LinkedHashSet<>(
                        Stream.concat(scopes.stream(), needed.stream()).toList()));
                System.out.println("Step-up " + (attempt + 1) + ": the challenge names scope '" + String.join(" ", needed)
                        + "'; asking for the union '" + String.join(" ", wanted) + "'");
                signIn(wanted);
            }
        }
    }

    public static void main(String[] args) {
        String user = "dara";
        String tool = "list_accounts";
        String toolArgs = null;
        String startScope = null;
        String replayAs = null;
        boolean replayWithoutScope = false;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--user" -> user = value(args, ++i);
                case "--tool" -> tool = value(args, ++i);
                case "--args" -> toolArgs = value(args, ++i);
                case "--scope" -> startScope = value(args, ++i);
                case "--replay-as" -> replayAs = value(args, ++i);
                case "--replay-without-scope" -> replayWithoutScope = true;
                default -> fail("unknown option " + args[i] + "; see the top of labs/s06/Connect.java");
            }
        }
        if (!USERS.containsKey(user) || (replayAs != null && !USERS.containsKey(replayAs))) {
            fail("users: ada, bram, chen, dara");
        }
        String customer = USERS.get(user).get(0);
        Map<String, Object> arguments = new LinkedHashMap<>();
        if (toolArgs != null) {
            arguments = Json.map(Json.read(toolArgs));
        }
        else if (tool.equals("make_payment")) {
            arguments.put("customer_id", customer);
            arguments.put("from_account_id", USERS.get(user).get(1));
            arguments.put("to_account_id", USERS.get(user).get(2));
            arguments.put("amount", "1.00");
            arguments.put("reference", "Lab s06");
            arguments.put("idempotency_key", "s06-" + randomHex(6));
        }
        else if (tool.equals("list_accounts")) {
            arguments.put("customer_id", customer);
        }
        if ((replayAs != null || replayWithoutScope) && !tool.equals("make_payment")) {
            fail("The replay options need --tool make_payment");
        }

        String serverUrl = System.getenv().getOrDefault("LEDGERGATE_URL", "http://localhost:8080").replaceAll("/+$", "");
        // 1. No token yet: the 401 says where the metadata is and which scope to start with.
        Client client = new Client(serverUrl, null, null, user);
        Call first = client.post(tool, arguments, null, "");
        if (first.status() != 401 || !first.params().containsKey("resource_metadata")) {
            fail("Expected a 401 with a challenge, got HTTP " + first.status());
        }
        // 2. The metadata, then 3. a token for the scopes we chose: --scope, else the challenge's.
        discover(first.params().get("resource_metadata"), serverUrl + "/mcp", client);
        client.signIn(words(startScope != null ? startScope : first.params().getOrDefault("scope", "")));

        if (replayAs != null) {
            // Dara is asked to confirm a payment. Another user sends her confirmation back.
            String state = firstRound(client, tool, arguments);
            if (state == null) {
                return;
            }
            Client other = new Client(serverUrl, client.resource, client.server, replayAs);
            other.signIn(client.scopes);
            System.out.println(replayAs + " sends " + user + "'s confirmation");
            show(confirm(other, tool, arguments, state));
        }
        else if (replayWithoutScope) {
            // The user confirms with a token that no longer has payments:write, then with one that has it.
            String state = firstRound(client, tool, arguments);
            if (state == null) {
                return;
            }
            List<String> weak = client.scopes.stream().filter(s -> !s.equals("payments:write")).toList();
            client.signIn(weak);
            System.out.println(user + " sends the confirmation with scope: " + String.join(" ", weak));
            show(confirm(client, tool, arguments, state));
            List<String> strong = new ArrayList<>(weak);
            strong.add("payments:write");
            client.signIn(strong);
            System.out.println(user + " sends the same confirmation with payments:write");
            show(confirm(client, tool, arguments, state));
        }
        else {
            Call call = client.callWithStepUp(tool, arguments);
            Map<String, Object> result = Json.map(call.body().get("result"));
            if (call.status() == 200 && "input_required".equals(result.get("resultType"))) {
                System.out.println("Input required: " + question(result) + "  -> accept");
                call = confirm(client, tool, arguments, (String) result.get("requestState"));
            }
            show(call);
        }
    }

    // ---- the flow ----

    static void discover(String metadataUrl, String mcpUrl, Client client) {
        Map<String, Object> resource = getJson(metadataUrl);
        if (!mcpUrl.equals(resource.get("resource"))) {   // RFC 9728 3.3: is it about this server?
            fail("The metadata is for another resource: " + resource.get("resource"));
        }
        String issuer = (String) Json.list(resource.get("authorization_servers")).get(0);
        URI parts = URI.create(issuer);
        String origin = parts.getScheme() + "://" + parts.getRawAuthority();
        String path = parts.getRawPath().replaceAll("/+$", "");
        for (String url : List.of(origin + "/.well-known/oauth-authorization-server" + path,
                origin + "/.well-known/openid-configuration" + path, origin + path + "/.well-known/openid-configuration")) {
            Reply reply = send(HttpRequest.newBuilder(URI.create(url)).build());
            if (reply.status() == 200) {
                System.out.println("GET " + url + " -> " + reply.status());
                Map<String, Object> server = Json.map(Json.read(reply.body()));
                if (!issuer.equals(server.get("issuer"))
                        || !Json.list(server.get("code_challenge_methods_supported")).contains("S256")) {
                    fail(issuer + ": metadata names another issuer, or no PKCE with S256");
                }
                client.resource = resource;
                client.server = server;
                return;
            }
        }
        fail("No authorization server metadata for " + issuer);
    }

    /** Authorization code flow with PKCE for one test user; returns the access token. */
    static String signIn(Map<String, Object> resource, Map<String, Object> server, String user, String scope) {
        String verifier = random(48);
        String codeChallenge;
        try {
            codeChallenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
                    MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        }
        catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        Map<String, String> query = new LinkedHashMap<>();
        query.put("response_type", "code");
        query.put("client_id", CLIENT_ID);
        query.put("redirect_uri", REDIRECT_URI);
        query.put("scope", scope);
        query.put("state", random(16));
        query.put("code_challenge", codeChallenge);
        query.put("code_challenge_method", "S256");
        query.put("resource", (String) resource.get("resource"));
        String url = server.get("authorization_endpoint") + "?" + form(query);
        Reply page = send(HttpRequest.newBuilder(URI.create(url)).build());
        Matcher action = Pattern.compile("<form[^>]*id=\"kc-form-login\"[^>]*action=\"([^\"]+)\"").matcher(page.body());
        if (!action.find()) {
            fail("No login page (HTTP " + page.status() + "); is Keycloak running?");
        }
        // Keycloak's cookies are marked Secure; on plain http we send them back by hand.
        String cookies = page.headers().allValues("Set-Cookie").stream().map(c -> c.split(";", 2)[0])
                .collect(Collectors.joining("; "));
        Reply signedIn = postForm(unescape(action.group(1)), Map.of("username", user, "password", user + "-local-only"),
                cookies);
        if (signedIn.status() != 302) {
            fail("Sign-in failed for " + user + " (HTTP " + signedIn.status() + ")");
        }
        Map<String, String> callback = params(URI.create(url).resolve(signedIn.header("Location")));
        if (!server.get("issuer").equals(callback.get("iss")) || !query.get("state").equals(callback.get("state"))) {
            fail("Refused: the authorization response names another issuer or another state");
        }
        if (callback.containsKey("error")) {
            fail("The authorization server said " + callback.get("error") + ": "
                    + callback.getOrDefault("error_description", ""));
        }
        Map<String, String> exchange = new LinkedHashMap<>();
        exchange.put("grant_type", "authorization_code");
        exchange.put("code", callback.get("code"));
        exchange.put("redirect_uri", REDIRECT_URI);
        exchange.put("client_id", CLIENT_ID);
        exchange.put("code_verifier", verifier);
        exchange.put("resource", (String) resource.get("resource"));
        String tokenEndpoint = (String) server.get("token_endpoint");
        Reply token = postForm(tokenEndpoint, exchange, null);
        System.out.println("POST " + tokenEndpoint + " -> " + token.status());
        if (token.status() != 200) {
            fail("Token request failed (HTTP " + token.status() + "): " + token.body());
        }
        String accessToken = (String) Json.map(Json.read(token.body())).get("access_token");
        String payload = new String(Base64.getUrlDecoder().decode(accessToken.split("\\.")[1]), StandardCharsets.UTF_8);
        System.out.println("Signed in as " + user + " with scope: " + Json.map(Json.read(payload)).getOrDefault("scope", ""));
        return accessToken;
    }

    /** Call until the server asks the user to confirm; returns the request state, or null if it did not ask. */
    static String firstRound(Client client, String tool, Map<String, Object> arguments) {
        Call call = client.callWithStepUp(tool, arguments);
        Map<String, Object> result = Json.map(call.body().get("result"));
        if (call.status() == 200 && "input_required".equals(result.get("resultType"))) {
            System.out.println("Input required: " + question(result));
            return (String) result.get("requestState");
        }
        show(call);
        return null;
    }

    static Call confirm(Client client, String tool, Map<String, Object> arguments, String state) {
        Map<String, Object> answer = new LinkedHashMap<>();
        answer.put("inputResponses", Map.of("confirm", Map.of("action", "accept", "content", Map.of("confirm", true))));
        answer.put("requestState", state);
        return client.post(tool, arguments, answer, " (confirmation)");
    }

    static String question(Map<String, Object> result) {
        Map<String, Object> confirm = Json.map(Json.map(result.get("inputRequests")).get("confirm"));
        return (String) Json.map(confirm.get("params")).get("message");
    }

    /** Print what the call ended with. */
    static void show(Call call) {
        Map<String, Object> body = call.body();
        if (body.containsKey("error")) {
            Map<String, Object> error = Json.map(body.get("error"));
            System.out.println("Error " + Json.write(error.get("code")) + ": " + error.get("message"));
        }
        else if (call.status() == 200) {
            Map<String, Object> result = Json.map(body.get("result"));
            if (Boolean.TRUE.equals(result.get("isError"))) {
                System.out.println("Tool error: " + textOf(result));
            }
            else if (result.get("structuredContent") != null) {
                System.out.println("Result: " + Json.write(result.get("structuredContent")));
            }
            else {
                System.out.println("Result: " + textOf(result));
            }
        }
    }

    static String textOf(Map<String, Object> result) {
        return Json.list(result.get("content")).stream().map(c -> String.valueOf(Json.map(c).getOrDefault("text", "")))
                .collect(Collectors.joining(" ")).strip();   // Spring AI ends a tool error's text with a line break
    }

    // ---- HTTP and small helpers ----

    static Map<String, Object> getJson(String url) {
        Reply reply = send(HttpRequest.newBuilder(URI.create(url)).build());
        System.out.println("GET " + url + " -> " + reply.status());
        if (reply.status() != 200) {
            fail("No metadata at " + url + " (HTTP " + reply.status() + ")");
        }
        return Json.map(Json.read(reply.body()));
    }

    static Reply postForm(String url, Map<String, String> data, String cookies) {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form(data)));
        if (cookies != null && !cookies.isEmpty()) {
            request.header("Cookie", cookies);
        }
        return send(request.build());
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

    /** The parameters of a Bearer WWW-Authenticate header, names in lower case. */
    static Map<String, String> challengeParams(String header) {
        Map<String, String> out = new HashMap<>();
        if (header != null) {
            Matcher m = Pattern.compile("([A-Za-z_]+)=\"([^\"]*)\"").matcher(header);
            while (m.find()) {
                out.put(m.group(1).toLowerCase(), m.group(2));
            }
        }
        return out;
    }

    static List<String> words(String text) {
        return text.isBlank() ? List.of() : List.of(text.trim().split("\\s+"));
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

    static String unescape(String text) {
        return text.replace("&amp;", "&").replace("&quot;", "\"").replace("&#39;", "'").replace("&lt;", "<")
                .replace("&gt;", ">");
    }

    static String random(int bytes) {
        byte[] value = new byte[bytes];
        RANDOM.nextBytes(value);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }

    static String randomHex(int bytes) {
        byte[] value = new byte[bytes];
        RANDOM.nextBytes(value);
        return java.util.HexFormat.of().formatHex(value);
    }

    static String value(String[] args, int i) {
        if (i >= args.length) {
            fail("an option is missing its value");
        }
        return args[i];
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

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Lab s04 helper: sign in as a test user and print an access token.
 *
 *     java labs/s04/GetToken.java dara              a token for LedgerGate
 *     java labs/s04/GetToken.java dara rewards      a token for another server (the bank's Rewards)
 *
 * It does what an MCP client does, step by step, and plays the browser too:
 *   1. read LedgerGate's metadata (RFC 9728), check it is for LedgerGate ("resource"), and learn which
 *      authorization server issues its tokens;
 *   2. read that server's metadata, in the order the MCP spec gives; check its "issuer" and that it does PKCE;
 *   3. run the authorization code flow with PKCE (S256) and the "resource" parameter (RFC 8707);
 *   4. fill in Keycloak's login form with the user's test password (user-local-only), as you would in a browser;
 *   5. check "iss" in the redirect (RFC 9207) and swap the code for a token.
 * JDK only. LEDGERGATE_URL sets the server address (default http://localhost:8080).
 * Test users and passwords exist only in this lab's Keycloak realm.
 */
public class GetToken {

    static final String REDIRECT_URI = "http://127.0.0.1:8976/callback";   // registered; nothing listens there
    static final String CLIENT_ID = "ledgergate-lab";
    static final HttpClient HTTP = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();

    public static void main(String[] args) throws Exception {
        if (args.length < 1 || args.length > 2) {
            fail("usage: java labs/s04/GetToken.java <user> [scope]");
        }
        String user = args[0];
        String server = System.getenv().getOrDefault("LEDGERGATE_URL", "http://localhost:8080").replaceAll("/+$", "");
        // 1. Who issues LedgerGate's tokens?
        HttpResponse<String> metadata = get(server + "/.well-known/oauth-protected-resource/mcp");
        if (metadata.statusCode() != 200) {
            fail("No metadata at " + server + " (HTTP " + metadata.statusCode() + "); is LEDGERGATE_URL right?");
        }
        String resource = metadata.body();
        String resourceId = field(resource, "resource");
        if (!(server + "/mcp").equals(resourceId)) {   // RFC 9728 3.3: is it about this server?
            fail("The metadata is for another resource: " + resourceId);
        }
        String issuer = firstOf(resource, "authorization_servers");
        if (issuer == null || issuer.isEmpty()) {
            fail("The metadata lists no authorization server");
        }
        // 2. Where are that server's endpoints? Try the spec's three addresses, in order.
        URI parts = URI.create(issuer);
        String origin = parts.getScheme() + "://" + parts.getRawAuthority();
        String path = parts.getRawPath().replaceAll("/+$", "");
        String authServer = null;
        for (String url : List.of(origin + "/.well-known/oauth-authorization-server" + path,
                origin + "/.well-known/openid-configuration" + path, origin + path + "/.well-known/openid-configuration")) {
            HttpResponse<String> reply = get(url);
            if (reply.statusCode() == 200 && reply.body().strip().startsWith("{")) {   // not JSON: the next one
                authServer = reply.body();
                break;
            }
        }
        if (authServer == null || !issuer.equals(field(authServer, "issuer"))) {
            fail("No metadata for " + issuer + ", or it names another issuer");
        }
        if (!listOf(authServer, "code_challenge_methods_supported").contains("S256")) {
            fail(issuer + " does not support PKCE with S256");
        }
        // 3. The authorization request, with PKCE and the resource we want a token for.
        String verifier = random(48);
        String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        String state = random(16);
        String scope = args.length == 2 ? args[1] : String.join(" ", listOf(resource, "scopes_supported"));
        Map<String, String> query = new LinkedHashMap<>();
        query.put("response_type", "code");
        query.put("client_id", CLIENT_ID);
        query.put("redirect_uri", REDIRECT_URI);
        query.put("scope", scope);
        query.put("state", state);
        query.put("code_challenge", challenge);
        query.put("code_challenge_method", "S256");
        query.put("resource", resourceId);
        HttpResponse<String> page = get(field(authServer, "authorization_endpoint") + "?" + form(query));
        Matcher action = Pattern.compile("<form[^>]*id=\"kc-form-login\"[^>]*action=\"([^\"]+)\"").matcher(page.body());
        if (!action.find()) {   // Keycloak redirects with an error instead, e.g. for an unknown scope
            String error = page.headers().firstValue("Location").map(l -> params(URI.create(l)).get("error_description"))
                    .orElse("is Keycloak running with the lab realm?");
            fail("No login page (HTTP " + page.statusCode() + "): " + error);
        }
        // 4. The login form. Keycloak's cookies are marked Secure; on plain http we send them back by hand.
        String cookies = page.headers().allValues("Set-Cookie").stream().map(c -> c.split(";", 2)[0])
                .collect(Collectors.joining("; "));
        HttpResponse<String> signedIn = post(action.group(1).replace("&amp;", "&"),
                Map.of("username", user, "password", user + "-local-only"), cookies);
        if (signedIn.statusCode() != 302) {
            fail("Sign-in failed for " + user + " (HTTP " + signedIn.statusCode() + ")");
        }
        Map<String, String> callback = params(URI.create(signedIn.headers().firstValue("Location").orElseThrow()));
        // 5. The answer must be ours (state) and from the issuer we chose (iss); then the code buys a token.
        if (!state.equals(callback.get("state")) || !issuer.equals(callback.get("iss"))) {
            fail("The authorization response is not for this request");
        }
        Map<String, String> exchange = new LinkedHashMap<>();
        exchange.put("grant_type", "authorization_code");
        exchange.put("code", callback.get("code"));
        exchange.put("redirect_uri", REDIRECT_URI);
        exchange.put("client_id", CLIENT_ID);
        exchange.put("code_verifier", verifier);
        exchange.put("resource", resourceId);
        HttpResponse<String> token = post(field(authServer, "token_endpoint"), exchange, null);
        if (token.statusCode() != 200) {
            fail("Token request failed (HTTP " + token.statusCode() + "): " + token.body());
        }
        System.out.println(field(token.body(), "access_token"));
    }

    static HttpResponse<String> get(String url) {
        return send(HttpRequest.newBuilder(URI.create(url)).build());
    }

    static HttpResponse<String> post(String url, Map<String, String> data, String cookies) {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form(data)));
        if (cookies != null && !cookies.isEmpty()) {
            request.header("Cookie", cookies);
        }
        return send(request.build());
    }

    static HttpResponse<String> send(HttpRequest request) {
        try {
            return HTTP.send(request, HttpResponse.BodyHandlers.ofString());
        }
        catch (Exception e) {   // refused, unknown host, timeout: one line, not a stack trace
            fail("Cannot reach " + request.uri() + ": " + e);
            return null;
        }
    }

    static String form(Map<String, String> data) {
        return data.entrySet().stream().map(e -> URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "="
                + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8)).collect(Collectors.joining("&"));
    }

    static Map<String, String> params(URI uri) {
        Map<String, String> out = new HashMap<>();
        for (String pair : uri.getRawQuery().split("&")) {
            String[] kv = pair.split("=", 2);
            out.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8),
                    kv.length > 1 ? URLDecoder.decode(kv[1], StandardCharsets.UTF_8) : "");
        }
        return out;
    }

    // A few lines of JSON reading are enough for these flat documents; no library needed.
    static String field(String json, String name) {
        Matcher m = Pattern.compile("\"" + Pattern.quote(name) + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        return m.find() ? m.group(1).replace("\\/", "/") : null;
    }

    static List<String> listOf(String json, String name) {
        Matcher m = Pattern.compile("\"" + Pattern.quote(name) + "\"\\s*:\\s*\\[([^\\]]*)\\]").matcher(json);
        if (!m.find()) {
            return List.of();
        }
        return Pattern.compile("\"([^\"]*)\"").matcher(m.group(1)).results().map(r -> r.group(1).replace("\\/", "/"))
                .toList();
    }

    static String firstOf(String json, String name) {
        List<String> values = listOf(json, name);
        return values.isEmpty() ? null : values.get(0);
    }

    static String random(int bytes) {
        byte[] value = new byte[bytes];
        new SecureRandom().nextBytes(value);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }

    static void fail(String message) {
        System.err.println(message);
        System.exit(1);
    }
}

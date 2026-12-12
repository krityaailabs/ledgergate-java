import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Lab s05 helper: reach LedgerGate through a client registered one of three ways.
 *
 *     java labs/s05/Connect.java pre-registered     the bank's own client, set up in Keycloak by an admin
 *     java labs/s05/Connect.java cimd               Budget Helper, known by the URL of its metadata document
 *     java labs/s05/Connect.java dcr                Budget Helper registers itself first (deprecated route)
 *     java labs/s05/Connect.java auto               the first route that applies, in the spec's order
 *     java labs/s05/Connect.java pre-registered --mix-up
 *                                                   the browser is sent to another issuer's address
 *
 * It does what an MCP client does and plays the browser too:
 *   1. read LedgerGate's metadata (RFC 9728) and its authorization server's metadata (RFC 8414), and see which
 *      registration routes that server offers;
 *   2. get a client ID by the route you chose;
 *   3. run the authorization code flow with PKCE (S256) and "resource" (RFC 8707), recording the issuer;
 *   4. sign in as Dara with her test password and, if Keycloak asks, answer its consent screen with Yes;
 *   5. check the authorization response: first its issuer (RFC 9207), then its state;
 *   6. swap the code for a token, and call tools/list on LedgerGate with it.
 * JDK only. LEDGERGATE_URL sets the server address (default http://localhost:8080).
 * Test users and passwords exist only in this lab's Keycloak realm.
 */
public class Connect {

    static final String USER = "dara";
    static final String REDIRECT_URI = "http://127.0.0.1:8976/callback";   // in every client's registration
    // Pre-registered client IDs, one per authorization server, keyed by its issuer (the spec's Authorization
    // Server Binding): never reuse a client ID with another authorization server.
    static final Map<String, String> PRE_REGISTERED = Map.of("http://localhost:8180/realms/ledgergate", "ledgergate-lab");
    // Budget Helper's metadata document. Its URL is its client ID (Client ID Metadata Documents).
    static final String CIMD_CLIENT_ID = "http://client-site/budget-helper.json";
    static final List<String> ROUTES = List.of("pre-registered", "cimd", "dcr", "auto");
    static final HttpClient HTTP = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();

    /**
     * RFC 9207 section 2.4, as the MCP spec's table puts it. Returns why the authorization response must be
     * refused, or null. Call it before anything else is done with the response, including showing its error.
     *
     * @param iss            the "iss" parameter of the response (null when absent)
     * @param recordedIssuer the issuer recorded when the request was sent, from validated metadata
     * @param advertised     authorization_response_iss_parameter_supported from that metadata
     */
    static String issuerProblem(String iss, String recordedIssuer, boolean advertised) {
        if (iss == null) {
            return advertised ? "the authorization server sends iss, but this response has none" : null;
        }
        if (!iss.equals(recordedIssuer)) {   // simple string comparison: no case folding, no slash or port tidying
            return "the authorization response names issuer " + iss + ", but the request went to " + recordedIssuer;
        }
        return null;
    }

    /**
     * The spec's order: a pre-registered client ID for this issuer, then CIMD if the server says it supports it,
     * then Dynamic Client Registration if it has an endpoint. Null: ask the user for a client ID.
     */
    /**
     * What is wrong with an authorization response, in the order it is checked: its issuer first, then its state,
     * and only then an error it reports. Null when its code may be used.
     */
    static String responseProblem(Map<String, String> callback, Map<String, String> flow, boolean advertised) {
        String problem = issuerProblem(callback.get("iss"), flow.get("issuer"), advertised);
        if (problem != null) {
            return "Refused: " + problem + ". The code was not sent anywhere.";
        }
        if (!flow.get("state").equals(callback.get("state"))) {
            return "Refused: the state does not match this request";
        }
        if (callback.containsKey("error")) {
            return "The authorization server said " + callback.get("error") + ": "
                    + callback.getOrDefault("error_description", "");
        }
        return null;
    }

    static String chooseRoute(String issuer, String authServer) {
        if (PRE_REGISTERED.containsKey(issuer)) {
            return "pre-registered";
        }
        if (bool(authServer, "client_id_metadata_document_supported")) {
            return "cimd";
        }
        if (field(authServer, "registration_endpoint") != null) {
            return "dcr";
        }
        return null;
    }

    public static void main(String[] args) throws Exception {
        List<String> rest = new ArrayList<>(List.of(args));
        boolean mixUp = rest.remove("--mix-up");
        if (rest.size() != 1 || !ROUTES.contains(rest.get(0))) {
            fail("usage: java labs/s05/Connect.java pre-registered|cimd|dcr|auto [--mix-up]");
        }
        String route = rest.get(0);
        String server = System.getenv().getOrDefault("LEDGERGATE_URL", "http://localhost:8080").replaceAll("/+$", "");
        // 1. Who issues LedgerGate's tokens, and how can a client get a client ID there?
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
        if (issuer == null) {
            fail("The metadata names no authorization server");
        }
        URI parts = URI.create(issuer);
        String origin = parts.getScheme() + "://" + parts.getRawAuthority();
        String path = parts.getRawPath().replaceAll("/+$", "");
        String authServer = null;
        for (String url : List.of(origin + "/.well-known/oauth-authorization-server" + path,
                origin + "/.well-known/openid-configuration" + path, origin + path + "/.well-known/openid-configuration")) {
            HttpResponse<String> reply = get(url);
            if (reply.statusCode() == 200) {
                authServer = reply.body();
                break;
            }
        }
        if (authServer == null || !issuer.equals(field(authServer, "issuer"))) {   // RFC 8414 3.3
            fail("No metadata for " + issuer + ", or it names another issuer");
        }
        if (!listOf(authServer, "code_challenge_methods_supported").contains("S256")) {
            fail(issuer + " does not support PKCE with S256");
        }
        System.out.println("Authorization server: " + issuer);
        System.out.println("  pre-registered client ID for this issuer: " + PRE_REGISTERED.getOrDefault(issuer, "none"));
        System.out.println("  client_id_metadata_document_supported: " + bool(authServer, "client_id_metadata_document_supported"));
        String registration = field(authServer, "registration_endpoint");
        System.out.println("  registration_endpoint: " + (registration == null ? "none" : registration));
        String scope = String.join(" ", listOf(resource, "scopes_supported"));
        // 2. A client ID, by the route asked for.
        if (route.equals("auto")) {
            route = chooseRoute(issuer, authServer);
            if (route == null) {
                fail("No route applies: enter a client ID by hand");
            }
        }
        System.out.println("Route: " + route);
        String clientId;
        if (route.equals("pre-registered")) {
            if (!PRE_REGISTERED.containsKey(issuer)) {
                fail("No pre-registered client ID for " + issuer + "; never reuse one from another server");
            }
            clientId = PRE_REGISTERED.get(issuer);
        }
        else if (route.equals("cimd")) {
            if (!bool(authServer, "client_id_metadata_document_supported")) {
                fail(issuer + " does not say it supports Client ID Metadata Documents");
            }
            clientId = CIMD_CLIENT_ID;
        }
        else {
            clientId = register(registration, "ledgergate");   // the client's own scope; the sign-in asks for the rest
        }
        System.out.println("client_id: " + clientId);
        // 3. The authorization request. The issuer is recorded with the PKCE verifier and the state.
        String verifier = random(48);
        String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        Map<String, String> flow = Map.of("issuer", issuer, "verifier", verifier, "state", random(16));
        Map<String, String> query = new LinkedHashMap<>();
        query.put("response_type", "code");
        query.put("client_id", clientId);
        query.put("redirect_uri", REDIRECT_URI);
        query.put("scope", scope);
        query.put("state", flow.get("state"));
        query.put("code_challenge", challenge);
        query.put("code_challenge_method", "S256");
        query.put("resource", resourceId);
        String endpoint = field(authServer, "authorization_endpoint");
        if (mixUp) {   // as an attacker's authorization server would: send the user on to another issuer
            endpoint = endpoint.replaceFirst("//localhost:", "//127.0.0.1:");
            System.out.println("--mix-up: the browser is sent to " + endpoint);
        }
        // 4. The user signs in (and consents, for a client the bank has not set up itself).
        String location = signIn(endpoint + "?" + form(query), new ArrayList<>());
        Map<String, String> callback = params(URI.create(location));
        // 5. Check the response before using anything in it: its issuer first, then its state.
        String problem = responseProblem(callback, flow,
                bool(authServer, "authorization_response_iss_parameter_supported"));
        if (problem != null) {
            fail(problem);
        }
        System.out.println("Authorization response: iss = " + callback.getOrDefault("iss", "(none)"));   // checked
        // 6. The code buys a token at the recorded issuer's token endpoint, for LedgerGate.
        Map<String, String> exchange = new LinkedHashMap<>();
        exchange.put("grant_type", "authorization_code");
        exchange.put("code", callback.get("code"));
        exchange.put("redirect_uri", REDIRECT_URI);
        exchange.put("client_id", clientId);
        exchange.put("code_verifier", flow.get("verifier"));
        exchange.put("resource", resourceId);
        HttpResponse<String> token = post(field(authServer, "token_endpoint"), exchange, null);
        if (token.statusCode() != 200) {
            fail("Token request failed (HTTP " + token.statusCode() + "): " + token.body());
        }
        String accessToken = field(token.body(), "access_token");
        String payload = new String(Base64.getUrlDecoder().decode(accessToken.split("\\.")[1]), StandardCharsets.UTF_8);
        String audience = field(payload, "aud") != null ? field(payload, "aud") : listOf(payload, "aud").toString();
        System.out.println("Token: iss = " + field(payload, "iss") + ", azp = " + field(payload, "azp") + ", aud = "
                + audience);
        toolsList(server, accessToken);
    }

    /** Dynamic Client Registration (RFC 7591): ask the authorization server for a new client ID. */
    static String register(String endpoint, String scope) {
        if (endpoint == null) {
            fail("This authorization server has no registration_endpoint");
        }
        String request = "{\"client_name\": \"Budget Helper\", \"redirect_uris\": [\"" + REDIRECT_URI + "\"], "
                + "\"grant_types\": [\"authorization_code\"], \"response_types\": [\"code\"], "
                + "\"token_endpoint_auth_method\": \"none\", "     // a public client: no secret
                + "\"application_type\": \"native\", "              // a tool on this machine with a loopback redirect
                + "\"scope\": \"" + scope + "\"}";
        HttpResponse<String> reply = send(HttpRequest.newBuilder(URI.create(endpoint))
                .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(request)).build());
        if (reply.statusCode() != 201) {
            fail("Registration refused (HTTP " + reply.statusCode() + "): " + reply.body());
        }
        String clientId = field(reply.body(), "client_id");
        System.out.println("Registered at " + endpoint + ": HTTP " + reply.statusCode() + ", client_id " + clientId);
        return clientId;
    }

    /** The login form, then the consent screen if Keycloak shows one. Returns the redirect to the client. */
    static String signIn(String authUrl, List<String> cookies) {
        HttpResponse<String> page = get(authUrl);
        Matcher action = Pattern.compile("<form[^>]*id=\"kc-form-login\"[^>]*action=\"([^\"]+)\"").matcher(page.body());
        if (!action.find()) {   // Keycloak shows an error page or redirects with an error instead
            String location = page.headers().firstValue("Location").orElse(null);
            if (location != null) {
                return location;
            }
            Matcher message = Pattern.compile("class=\"instruction\">([^<]*)").matcher(page.body());
            fail("No login page (HTTP " + page.statusCode() + "): "
                    + (message.find() ? unescape(message.group(1)).strip() : "is Keycloak running?"));
        }
        // Keycloak's cookies are marked Secure; on plain http we send them back by hand.
        page.headers().allValues("Set-Cookie").forEach(c -> cookies.add(c.split(";", 2)[0]));
        HttpResponse<String> signedIn = post(unescape(action.group(1)),
                Map.of("username", USER, "password", USER + "-local-only"), String.join("; ", cookies));
        if (signedIn.statusCode() != 302) {
            fail("Sign-in failed for " + USER + " (HTTP " + signedIn.statusCode() + ")");
        }
        String location = URI.create(authUrl).resolve(signedIn.headers().firstValue("Location").orElseThrow()).toString();
        if (location.contains("/login-actions/required-action")) {   // Keycloak asks the user to consent
            HttpResponse<String> consent = send(HttpRequest.newBuilder(URI.create(location))
                    .header("Cookie", String.join("; ", cookies)).build());
            System.out.println("Consent screen: " + String.join(" | ", pageLines(consent.body())) + "  -> Yes");
            Matcher form = Pattern.compile("<form[^>]*action=\"([^\"]+)\"[^>]*method=\"POST\"").matcher(consent.body());
            Matcher code = Pattern.compile("name=\"code\" value=\"([^\"]*)\"").matcher(consent.body());
            if (!form.find() || !code.find()) {
                fail("Unexpected consent page (HTTP " + consent.statusCode() + ")");
            }
            HttpResponse<String> answered = post(URI.create(authUrl).resolve(unescape(form.group(1))).toString(),
                    Map.of("code", code.group(1), "accept", "Yes"), String.join("; ", cookies));
            if (answered.statusCode() != 302) {
                fail("Consent failed (HTTP " + answered.statusCode() + ")");
            }
            location = answered.headers().firstValue("Location").orElseThrow();
        }
        return location;
    }

    /** The visible lines of the consent screen's title and list, as a user would read them. */
    static List<String> pageLines(String page) {
        List<String> lines = new ArrayList<>();
        Matcher m = Pattern.compile("id=\"kc-page-title\">(.*?)</h1>|<li(?:\\s[^>]*)?>(.*?)</li>", Pattern.DOTALL).matcher(page);
        while (m.find()) {
            String text = unescape((m.group(1) != null ? m.group(1) : m.group(2)).replaceAll("<[^>]+>", " "))
                    .replaceAll("\\s+", " ").strip();
            if (!text.isEmpty()) {
                lines.add(text);
            }
        }
        return lines;
    }

    static void toolsList(String server, String token) {
        String body = "{\"jsonrpc\": \"2.0\", \"id\": 1, \"method\": \"tools/list\", \"params\": {\"_meta\": {"
                + "\"io.modelcontextprotocol/protocolVersion\": \"2026-07-28\", "
                + "\"io.modelcontextprotocol/clientInfo\": {\"name\": \"lab-s05-connect\", \"version\": \"1.0.0\"}, "
                + "\"io.modelcontextprotocol/clientCapabilities\": {}}}}";
        HttpResponse<String> reply = send(HttpRequest.newBuilder(URI.create(server + "/mcp"))
                .header("Authorization", "Bearer " + token).header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream").header("MCP-Protocol-Version", "2026-07-28")
                .header("Mcp-Method", "tools/list").POST(HttpRequest.BodyPublishers.ofString(body)).build());
        long count = Pattern.compile("\"inputSchema\"").matcher(reply.body()).results().count();
        System.out.println("LedgerGate tools/list: HTTP " + reply.statusCode()
                + (reply.statusCode() == 200 ? ", " + count + " tools" : ""));
        if (reply.statusCode() != 200) {
            System.exit(1);
        }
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
        if (uri.getRawQuery() == null) {
            return out;
        }
        for (String pair : uri.getRawQuery().split("&")) {
            String[] kv = pair.split("=", 2);
            out.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8),
                    kv.length > 1 ? URLDecoder.decode(kv[1], StandardCharsets.UTF_8) : "");
        }
        return out;
    }

    static String unescape(String text) {
        return text.replace("&amp;", "&").replace("&quot;", "\"").replace("&#39;", "'").replace("&lt;", "<")
                .replace("&gt;", ">");
    }

    // A few lines of JSON reading are enough for these flat documents; no library needed.
    static String field(String json, String name) {
        Matcher m = Pattern.compile("\"" + Pattern.quote(name) + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        return m.find() ? m.group(1).replace("\\/", "/") : null;
    }

    static boolean bool(String json, String name) {
        return Pattern.compile("\"" + Pattern.quote(name) + "\"\\s*:\\s*true").matcher(json).find();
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

package labs.ledgergate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** The lab s05 client helper (labs/s05/Connect.java): the parts that need no running Keycloak. */
class ClientHelperTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final JsonNode REALM = JSON.readTree(Path.of("keycloak", "ledgergate-realm.json").toFile());
    private static final String ISSUER = "http://localhost:8180/realms/ledgergate";

    private static JsonNode named(JsonNode list, String field, String value) {
        for (JsonNode item : list) {
            if (value.equals(item.get(field).asString())) {
                return item;
            }
        }
        throw new AssertionError("no " + field + " " + value);
    }

    @Test
    void aPreRegisteredClientIdBelongsToOneAuthorizationServer() throws Exception {
        // The spec's Authorization Server Binding: a client ID is kept with the issuer that gave it out.
        assertEquals(Map.of(ISSUER, "ledgergate-lab"), ConnectHelper.field("PRE_REGISTERED"));
    }

    @Test
    void thePreRegisteredClientIsSetUpForTheHelper() throws Exception {
        JsonNode client = named(REALM.get("clients"), "clientId", "ledgergate-lab");
        assertTrue(client.get("publicClient").asBoolean());                      // no secret on a learner's laptop
        assertTrue(client.get("redirectUris").toString().contains("\"" + ConnectHelper.field("REDIRECT_URI") + "\""));
        assertEquals("S256", client.get("attributes").get("pkce.code.challenge.method").asString());
    }

    // --- Section 5.3: Client ID Metadata Documents -----------------------------------------------------

    private static JsonNode document(String name) {
        return JSON.readTree(Path.of("client-site", name).toFile());
    }

    @Test
    void theCimdDocumentIsValidForItsOwnUrl() throws Exception {
        JsonNode document = document("budget-helper.json");
        // The URL is the client ID: client-site serves this folder, so the file name is the URL's path.
        assertEquals("http://client-site/budget-helper.json", ConnectHelper.field("CIMD_CLIENT_ID"));
        assertEquals(ConnectHelper.field("CIMD_CLIENT_ID"), document.get("client_id").asString());   // exactly
        for (String required : List.of("client_id", "client_name", "redirect_uris")) {
            assertTrue(document.has(required), required);
        }
        assertEquals(List.of(ConnectHelper.field("REDIRECT_URI")),
                List.of(document.get("redirect_uris").get(0).asString()));
        assertEquals(1, document.get("redirect_uris").size());
        assertEquals("none", document.get("token_endpoint_auth_method").asString());   // public, like the document
        assertFalse(document.has("client_secret") || document.has("client_secret_expires_at"));
    }

    @Test
    void theCopiedDocumentNamesAnotherUrl() {
        assertNotEquals("http://client-site/copied-budget-helper.json",
                document("copied-budget-helper.json").get("client_id").asString());
    }

    @Test
    void keycloakFetchesDocumentsOnlyFromClientSite() {
        JsonNode policy = named(REALM.get("clientPolicies").get("policies"), "name", "client-id-metadata-documents");
        JsonNode condition = policy.get("conditions").get(0).get("configuration");
        assertEquals("[\"client-site\"]", condition.get("client-id-uri-allow-permitted-domains").toString());
        assertEquals("[\"client-id-metadata-documents\"]", policy.get("profiles").toString());
    }

    @Test
    void everyClientMustUsePkceWithS256() {
        JsonNode policy = named(REALM.get("clientPolicies").get("policies"), "name", "pkce-s256");
        assertEquals("[{\"condition\":\"any-client\",\"configuration\":{}}]", policy.get("conditions").toString());
    }

    // --- Section 5.4: Dynamic Client Registration, and the order a client tries the routes in ------------

    private static final String FULL =
            "{\"client_id_metadata_document_supported\": true, \"registration_endpoint\": \"http://as.example/register\"}";
    private static final String OTHER = "http://as.example/realms/other";   // no client ID for this one

    static Stream<Arguments> routes() {
        return Stream.of(
                Arguments.of(ISSUER, FULL, "pre-registered"),                                  // 1. pre-registered
                Arguments.of(OTHER, FULL, "cimd"),                                             // 2. CIMD, if advertised
                Arguments.of(OTHER, "{\"registration_endpoint\": \"http://as.example/register\"}", "dcr"),   // 3. DCR
                Arguments.of(OTHER, FULL.replace("true", "false"), "dcr"),
                Arguments.of(OTHER, "{}", null));                                              // 4. ask the user
    }

    @ParameterizedTest
    @MethodSource("routes")
    void routesAreTriedInTheSpecOrder(String issuer, String server, String route) throws Exception {
        assertEquals(route, ConnectHelper.call("chooseRoute", new Class<?>[] {String.class, String.class}, issuer, server));
    }

    @Test
    void anonymousRegistrationIsOpenOnlyForLoopbackRedirects() {
        Map<String, JsonNode> policies = new HashMap<>();
        for (JsonNode c : REALM.get("components")
                .get("org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy")) {
            policies.put(c.get("subType").asString() + "/" + c.get("providerId").asString(), c.get("config"));
        }
        assertEquals("{\"host-sending-registration-request-must-match\":[\"false\"],\"client-uris-must-match\":[\"true\"],"
                + "\"trusted-hosts\":[\"127.0.0.1\"]}", policies.get("anonymous/trusted-hosts").toString());
        assertEquals("[\"ledgergate\",\"accounts:read\",\"payments:write\"]",
                policies.get("anonymous/allowed-client-templates").get("allowed-client-scopes").toString());
        assertTrue(policies.containsKey("anonymous/consent-required"));   // the user is asked about every new client
    }
}

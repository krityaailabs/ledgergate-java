package labs.ledgergate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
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
}

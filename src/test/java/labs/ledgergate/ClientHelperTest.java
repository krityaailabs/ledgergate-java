package labs.ledgergate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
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
}

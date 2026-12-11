package labs.ledgergate.web;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.availability.AvailabilityChangeEvent;
import org.springframework.boot.availability.ReadinessState;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.ApplicationContext;
import org.springframework.test.annotation.DirtiesContext;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@DirtiesContext
class ReadinessTest {

    @LocalServerPort
    private int port;

    @Autowired
    private ApplicationContext context;

    private HttpResponse<String> get(String path) throws Exception {
        return HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://localhost:" + port + path)).GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void readyThenOutOfService() throws Exception {
        HttpResponse<String> up = get("/readyz");
        assertEquals(200, up.statusCode());
        assertEquals("{\"status\":\"UP\"}", up.body());
        assertEquals(200, get("/livez").statusCode());
        assertEquals(401, get("/actuator/env").statusCode());   // not exposed: needs a token, and would be 404 with one

        AvailabilityChangeEvent.publish(context, ReadinessState.REFUSING_TRAFFIC);
        HttpResponse<String> down = get("/readyz");
        assertEquals(503, down.statusCode());
        assertEquals("{\"status\":\"OUT_OF_SERVICE\"}", down.body());
        assertEquals(200, get("/healthz").statusCode());
    }
}

package labs.ledgergate.web;

import java.util.LinkedHashMap;
import java.util.Map;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Plain HTTP health check. The protocol has no ping any more, so health is an HTTP endpoint. */
@RestController
public class HealthController {

    private final String name;
    private final String version;

    public HealthController(@Value("${spring.ai.mcp.server.name}") String name,
            @Value("${spring.ai.mcp.server.version}") String version) {
        this.name = name;
        this.version = version;
    }

    @GetMapping("/healthz")
    public Map<String, String> healthz() {
        Map<String, String> body = new LinkedHashMap<>();
        body.put("status", "ok");
        body.put("server", name);
        body.put("version", version);
        return body;
    }
}

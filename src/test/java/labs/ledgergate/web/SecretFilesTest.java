package labs.ledgergate.web;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Configuration;

/** A secret may be a file in the secrets folder; a trailing newline is not part of it. */
class SecretFilesTest {

    @Configuration
    static class Empty {
    }

    private ConfigurableApplicationContext start(Path dir, String... props) {
        String[] all = new String[props.length + 3];
        System.arraycopy(props, 0, all, 0, props.length);
        all[props.length] = "--spring.config.import=optional:configtree:"
                + dir.toAbsolutePath().toString().replace('\\', '/') + "/";   // a drive letter on Windows
        all[props.length + 1] = "--spring.main.banner-mode=off";
        all[props.length + 2] = "--ledgergate.x=1";
        return new SpringApplicationBuilder(Empty.class).web(WebApplicationType.NONE).run(all);
    }

    @Test
    void fileValueIsTrimmed(@TempDir Path dir) throws Exception {
        Files.writeString(dir.resolve("request-state"), "a".repeat(48) + "\n");
        try (ConfigurableApplicationContext c = start(dir)) {
            assertEquals("a".repeat(48), c.getEnvironment().resolvePlaceholders("${request-state:}"));
            assertEquals("a".repeat(48),
                    c.getEnvironment().resolvePlaceholders("${LEDGERGATE_REQUEST_STATE_SECRET:${request-state:}}"));
        }
    }

    @Test
    void environmentWinsOverFile(@TempDir Path dir) throws Exception {
        Files.writeString(dir.resolve("request-state"), "from-file\n");
        try (ConfigurableApplicationContext c = start(dir, "--LEDGERGATE_REQUEST_STATE_SECRET=from-env")) {
            assertEquals("from-env",
                    c.getEnvironment().resolvePlaceholders("${LEDGERGATE_REQUEST_STATE_SECRET:${request-state:}}"));
        }
    }
}

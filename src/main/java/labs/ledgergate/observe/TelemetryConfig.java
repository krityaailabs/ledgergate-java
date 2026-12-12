package labs.ledgergate.observe;

import io.opentelemetry.api.OpenTelemetry;
import java.lang.reflect.Method;
import java.util.HashSet;
import java.util.Set;
import org.springframework.ai.mcp.annotation.McpTool;
import org.springframework.aop.support.AopUtils;
import org.springframework.context.ApplicationContext;
import org.springframework.context.event.ContextRefreshedEvent;
import org.springframework.context.event.EventListener;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Installs OpenTelemetry at start-up (Telemetry.setup), with the server's version on every span and metric. */
@Configuration
public class TelemetryConfig {

    /** Closed on shutdown, which sends the spans and metrics still waiting. */
    @Bean
    OpenTelemetry openTelemetry(@Value("${spring.ai.mcp.server.version}") String version) {
        return Telemetry.setup(version);
    }

    /** The registered tools, read from their @McpTool methods: the only tool names a label or record keeps. */
    @EventListener
    void registeredTools(ContextRefreshedEvent event) {
        ApplicationContext context = event.getApplicationContext();
        Set<String> names = new HashSet<>();
        for (String bean : context.getBeanDefinitionNames()) {
            Class<?> type = context.getType(bean);
            // Singletons only: asking for a prototype or request-scoped bean here would create one, or fail.
            if (type == null || !context.isSingleton(bean)) {
                continue;
            }
            for (Method method : AopUtils.getTargetClass(context.getBean(bean)).getMethods()) {
                McpTool tool = method.getAnnotation(McpTool.class);
                if (tool != null) {
                    names.add(tool.name());
                }
            }
        }
        Telemetry.setTools(names);
    }
}

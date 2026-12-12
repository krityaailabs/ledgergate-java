package labs.ledgergate.tools;

import java.util.List;
import java.util.Map;

import io.modelcontextprotocol.modern.McpSchema.Tool;
import io.modelcontextprotocol.modern.server.feature.McpSyncTool;
import org.springframework.ai.mcp.annotation.method.tool.utils.McpJsonSchemaGenerator;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

import labs.ledgergate.bank.Payment;

/**
 * Gives make_payment the output schema of Payment.
 *
 * make_payment answers either a Payment or input-required, so its Java return type is CallToolOutcome, and
 * Spring AI 2.1.0 makes no output schema from that type. This adds the schema Spring AI would make for
 * Payment (the same generator as generateOutputSchema), so clients see the same schema on both tracks and
 * the SDK checks every completed result against it.
 */
@Component
public class PaymentOutputSchema implements BeanPostProcessor {

    @Override
    @SuppressWarnings("unchecked")
    public Object postProcessAfterInitialization(Object bean, String beanName) {
        if (!(bean instanceof List<?> tools) || tools.stream().noneMatch(PaymentOutputSchema::isMakePayment)) {
            return bean;
        }
        Map<String, Object> schema = JsonMapper.builder().build()
                .readValue(McpJsonSchemaGenerator.generateFromType(Payment.class), Map.class);
        // Payment.status is a plain String in Java; the Python track's Literal gives the two values. Say them here.
        ((Map<String, Object>) ((Map<String, Object>) schema.get("properties")).get("status"))
                .put("enum", List.of("completed", "cancelled"));
        return tools.stream().map(t -> isMakePayment(t) ? withSchema((McpSyncTool) t, schema) : t).toList();
    }

    private static boolean isMakePayment(Object tool) {
        return tool instanceof McpSyncTool sync && "make_payment".equals(sync.definition().name());
    }

    private static McpSyncTool withSchema(McpSyncTool tool, Map<String, Object> schema) {
        Tool d = tool.definition();
        Tool defined = new Tool(d.name(), d.title(), d.description(), d.inputSchema(), schema, d.annotations(),
                d.meta(), d.icons());
        return McpSyncTool.of(defined, tool.requiredCapabilities(), tool.handler());
    }
}

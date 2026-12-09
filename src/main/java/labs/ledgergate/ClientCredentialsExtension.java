package labs.ledgergate;

import java.util.Set;

import io.modelcontextprotocol.modern.McpSchema.Result;
import io.modelcontextprotocol.modern.McpSchema.ServerCapabilities;
import io.modelcontextprotocol.modern.server.McpAsyncResponse;
import io.modelcontextprotocol.modern.server.McpFeature;
import io.modelcontextprotocol.modern.server.McpRequestContext;
import io.modelcontextprotocol.modern.server.McpServer;
import org.springframework.ai.mcp.customizer.McpServerCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import reactor.core.publisher.Mono;

/**
 * Section 7: LedgerGate tells clients, in its server/discover answer, that machines may sign in with the OAuth
 * client credentials extension. The SDK's own way to add a capability is a feature that serves no method and only
 * contributes to the capabilities; nothing else in the answer changes.
 */
@Configuration(proxyBeanMethods = false)
class ClientCredentialsExtension {

    static final String ID = "io.modelcontextprotocol/oauth-client-credentials";

    @Bean
    McpServerCustomizer<McpServer.Builder> advertiseClientCredentials() {
        return builder -> builder.feature(new McpFeature() {

            @Override
            public Set<String> methods() {
                return Set.of();
            }

            @Override
            public Mono<? extends McpAsyncResponse<? extends Result>> handle(McpRequestContext ctx, Object params) {
                return Mono.error(new UnsupportedOperationException("serves no method"));
            }

            @Override
            public void capabilities(ServerCapabilities.Builder capabilities) {
                capabilities.extension(ID, java.util.Map.of());
            }
        });
    }
}

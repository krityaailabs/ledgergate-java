package labs.ledgergate.security;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.server.McpTransportContextExtractor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.servlet.function.ServerRequest;

/**
 * Who is calling: LedgerGate serves a request only with an access token its authorization server issued.
 * The authorization server is Keycloak (realm "ledgergate"). It signs each access token with a private key;
 * LedgerGate checks the signature with the public keys Keycloak publishes (the JWKS), then the claims.
 */
@Configuration
public class SecurityConfig {

    static final Duration CLOCK_SKEW = Duration.ofSeconds(10);   // the same on both tracks

    @Bean
    SecurityFilterChain api(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(requests -> requests
                        .requestMatchers("/healthz", "/error").permitAll()
                        .anyRequest().authenticated())              // /mcp and everything else need a token
                .oauth2ResourceServer(server -> server.jwt(Customizer.withDefaults()))
                // A bearer token on every request and no browser session: nothing for CSRF to protect.
                .csrf(csrf -> csrf.disable())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
        return http.build();
    }

    @Bean
    JwtDecoder jwtDecoder(@Value("${ledgergate.auth.jwks-url}") String jwksUrl,
            @Value("${ledgergate.auth.issuer}") String issuer, @Value("${ledgergate.auth.resource}") String resource) {
        // Fetches the key set on first use, caches it, and fetches again when a token names a key it has not seen.
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(jwksUrl)
                .jwsAlgorithm(SignatureAlgorithm.RS256)   // signature: only what Keycloak uses; never "none" or HS256
                .build();
        decoder.setJwtValidator(tokenValidator(issuer, resource));
        return decoder;
    }

    /** Every check on the claims, after the signature. Public so the lab check can call it. */
    public static OAuth2TokenValidator<Jwt> tokenValidator(String issuer, String audience) {
        JwtTimestampValidator expiry = new JwtTimestampValidator(CLOCK_SKEW);   // "exp" in the past is refused
        expiry.setAllowEmptyExpiryClaim(false);                               // and a token without one too
        return new DelegatingOAuth2TokenValidator<>(List.of(
                expiry,
                new JwtIssuerValidator(issuer),                                // issuer: exactly ours
                new JwtClaimValidator<String>(JwtClaimNames.SUB, sub -> sub != null && !sub.isBlank())
                // TODO(lab s04): check the audience: add new JwtAudienceValidator(audience) to this list.
                // Until then a token issued for any other server is accepted here.
        ));
    }

    /** Hands the signed-in user's "sub" to the tools, through the MCP transport context. */
    @Bean
    McpTransportContextExtractor<ServerRequest> signedInUser() {
        return request -> request.principal()
                .filter(JwtAuthenticationToken.class::isInstance)
                .map(principal -> McpTransportContext.create(
                        Map.of(SignedInUser.SUBJECT, ((JwtAuthenticationToken) principal).getToken().getSubject())))
                .orElse(McpTransportContext.EMPTY);
    }
}

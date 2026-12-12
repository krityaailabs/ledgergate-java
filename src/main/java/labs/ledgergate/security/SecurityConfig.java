package labs.ledgergate.security;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.proc.JWSKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.server.McpTransportContextExtractor;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.JwtAudienceValidator;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.servlet.function.ServerRequest;
import io.opentelemetry.context.Context;

import labs.ledgergate.observe.JsonLogFormatter;
import labs.ledgergate.observe.McpTelemetryFilter;
import labs.ledgergate.observe.Telemetry;

/**
 * Who is calling: LedgerGate serves a request only with an access token its authorization server issued.
 * The authorization server is Keycloak (realm "ledgergate"). It signs each access token with a private key;
 * LedgerGate checks the signature with the public keys Keycloak publishes (the JWKS), then the claims.
 */
@Configuration
public class SecurityConfig {

    static final Duration CLOCK_SKEW = Duration.ofSeconds(10);   // the same on both tracks

    static final String INVALID_TOKEN = "Invalid or expired access token";   // one text for every refused token
    // The minimal set (spec: scopes_supported). "ledgergate" puts LedgerGate in the token's audience;
    // payments:write is not listed: a client asks for it by step-up when a payment needs it.
    static final List<String> SCOPES = ToolScopes.SUPPORTED;
    private static final Log LOG = LogFactory.getLog("ledgergate.auth");   // the same logger names as Python
    private static final String WELL_KNOWN = "/.well-known/oauth-protected-resource";

    /** RFC 9728 3.1: the well-known string goes between the host and the path of our address. */
    static String metadataUrl(String resource) {
        URI uri = URI.create(resource);
        String path = uri.getPath() == null ? "" : uri.getPath().replaceAll("/+$", "");
        return uri.getScheme() + "://" + uri.getRawAuthority() + WELL_KNOWN + path;
    }

    @Bean
    SecurityFilterChain api(HttpSecurity http, @Value("${ledgergate.auth.issuer}") String issuer,
            @Value("${ledgergate.auth.resource}") String resource) throws Exception {
        String metadataUrl = metadataUrl(resource);
        String metadataPath = URI.create(metadataUrl).getRawPath();
        AuthenticationEntryPoint challenge = challenge(metadataUrl);
        http
                // Spring would answer any address under the well-known one (the root too), each describing our
                // resource, which only matches our own address (RFC 9728 3.3). Leave the others out: they
                // answer 404, as on the Python track.
                .securityMatcher(request -> !request.getRequestURI().startsWith(WELL_KNOWN)
                        || request.getRequestURI().equals(metadataPath))
                .authorizeHttpRequests(requests -> requests
                        .requestMatchers("/healthz", "/readyz", "/livez", "/error").permitAll()
                        .anyRequest().authenticated())              // /mcp and everything else need a token
                .oauth2ResourceServer(server -> server
                        .jwt(Customizer.withDefaults())
                        .authenticationEntryPoint(challenge)
                        // Keycloak's keys cannot be fetched: our failure, not the token's. 503, no challenge.
                        .withObjectPostProcessor(new ObjectPostProcessor<BearerTokenAuthenticationFilter>() {
                            @Override
                            public <O extends BearerTokenAuthenticationFilter> O postProcess(O filter) {
                                filter.setAuthenticationFailureHandler((request, response, failure) -> {
                                    if (failure instanceof AuthenticationServiceException) {
                                        unavailable(response, failure);
                                    }
                                    else {
                                        challenge.commence(request, response, failure);
                                    }
                                });
                                return filter;
                            }
                        })
                        // RFC 9728: where a client learns who issues our tokens. No token needed to read it.
                        .protectedResourceMetadata(metadata -> metadata.protectedResourceMetadataCustomizer(doc -> doc
                                .resource(resource)                    // from configuration, not the Host header
                                .authorizationServer(issuer)
                                .scopes(scopes -> scopes.addAll(SCOPES))
                                .resourceName("LedgerGate")
                                // Spring says true by default; LedgerGate does not bind tokens to certificates.
                                .claims(claims -> claims.remove("tls_client_certificate_bound_access_tokens")))))
                // A bearer token on every request and no browser session: nothing for CSRF to protect.
                // After the token is checked, before the tool runs: does the token carry the tool's scope?
                .addFilterAfter(new ScopeGuard(URI.create(resource).getPath(), metadataUrl),
                        BearerTokenAuthenticationFilter.class)
                // Section 12: then the span, the duration metric and the audit record of each MCP request.
                .addFilterAfter(new McpTelemetryFilter(URI.create(resource).getPath()), ScopeGuard.class)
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
                .jwtProcessorCustomizer(processor -> processor.setJWSKeySelector(
                        headerFirst(processor.getJWSKeySelector())))
                .build();
        decoder.setJwtValidator(tokenValidator(issuer, resource));
        return decoder;
    }

    /**
     * The header first, the same rule on both tracks: a token that names another algorithm or no key is refused
     * (401) before any key fetch, even while Keycloak's keys cannot be fetched. And once the key set has been
     * fetched, a token naming a key that cannot be found, because a refresh fails, is refused too (401), not a 503.
     */
    static JWSKeySelector<SecurityContext> headerFirst(JWSKeySelector<SecurityContext> keys) {
        AtomicBoolean fetched = new AtomicBoolean();
        return (header, context) -> {
            if (!JWSAlgorithm.RS256.equals(header.getAlgorithm())
                    || header.getKeyID() == null || header.getKeyID().isBlank()) {
                return List.of();                              // Nimbus: "no matching key(s) found", a 401
            }
            try {
                List<? extends java.security.Key> found = keys.selectJWSKeys(header, context);
                fetched.set(true);
                return found;
            }
            catch (KeySourceException unavailable) {
                if (fetched.get()) {
                    return List.of();                          // keys cached, this one unknown: the token's fault
                }
                throw unavailable;                             // never fetched: our failure, a 503
            }
        };
    }

    /** Every check on the claims, after the signature. Public so the lab check can call it. */
    public static OAuth2TokenValidator<Jwt> tokenValidator(String issuer, String audience) {
        JwtTimestampValidator expiry = new JwtTimestampValidator(CLOCK_SKEW);   // "exp" in the past is refused
        expiry.setAllowEmptyExpiryClaim(false);                               // and a token without one too
        return new DelegatingOAuth2TokenValidator<>(List.of(
                expiry,
                new JwtIssuerValidator(issuer),                                // issuer: exactly ours
                new JwtClaimValidator<String>(JwtClaimNames.SUB, sub -> sub != null && !sub.isBlank()),
                issuedInThePast(),                                             // "iat" in the future is refused
                // "azp" names the client; a payment's state is bound to it, so a token without one is refused.
                new JwtClaimValidator<String>("azp", azp -> azp != null && !azp.isBlank()),
                new JwtAudienceValidator(audience)));   // audience: issued for LedgerGate, not another server
    }

    /** "iat" later than now (beyond the skew): refused as the Python track does, with the reason "expired". */
    static OAuth2TokenValidator<Jwt> issuedInThePast() {
        return jwt -> {
            Instant issued = jwt.getIssuedAt();
            if (issued != null && issued.isAfter(Instant.now().plus(CLOCK_SKEW))) {
                return OAuth2TokenValidatorResult.failure(new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN,
                        "The token was used before its issue time", null));
            }
            return OAuth2TokenValidatorResult.success();
        };
    }

    /** Same bytes on both tracks. */
    static final String UNAVAILABLE = "{\"error\":\"temporarily_unavailable\",\"error_description\":"
            + "\"The keys to check access tokens cannot be fetched. Try again later.\"}";

    /** 503 when the key set cannot be fetched: no WWW-Authenticate, so the client is not sent to sign in again. */
    static void unavailable(HttpServletResponse response, Exception cause) throws IOException {
        LOG.error("Cannot fetch the key set: " + cause.getMessage());
        response.setStatus(HttpStatus.SERVICE_UNAVAILABLE.value());
        response.setHeader("Retry-After", "30");
        response.setContentType("application/json");
        response.getOutputStream().write(UNAVAILABLE.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * The 401 a client can act on: where our metadata is, the scopes to ask for, and, if a token was sent, that it
     * was not accepted. Spring's entry point already leaves the error code out when no token was sent
     * (RFC 6750 3.1), but it cannot put a scope after the metadata address, so we write the header ourselves.
     * Every refused token gets the same description; the reason goes to the log.
     */
    static AuthenticationEntryPoint challenge(String metadataUrl) {
        String where = "resource_metadata=\"" + metadataUrl + "\", scope=\"" + String.join(" ", SCOPES) + "\"";
        return (request, response, refused) -> {
            String header = "Bearer " + where;
            String reason = refusalReason(refused);
            if (refused instanceof OAuth2AuthenticationException) {
                MDC.put(JsonLogFormatter.REFUSAL_REASON, reason);
                try {
                    LOG.info("Refused an access token: " + refused.getMessage());   // the reason, never the token
                }
                finally {
                    MDC.remove(JsonLogFormatter.REFUSAL_REASON);
                }
                header = "Bearer error=\"invalid_token\", error_description=\"" + INVALID_TOKEN + "\", " + where;
            }
            // Section 12: counted by reason. Not written to the audit log: the caller has no verified identity, and one
            // record per anonymous request would let anyone fill the audit volume (payments need it to work).
            Telemetry.countRefusal(reason, HttpStatus.UNAUTHORIZED.value());
            response.setStatus(HttpStatus.UNAUTHORIZED.value());
            response.setHeader("WWW-Authenticate", header);
        };
    }

    /**
     * Which check refused a request, as one word from a fixed list (a metric label and a log field). The same words
     * on both tracks: missing (no token), malformed, signature, expired, issuer, audience.
     */
    static String refusalReason(AuthenticationException refused) {
        if (!(refused instanceof OAuth2AuthenticationException)) {
            return "missing";
        }
        if (refused.getCause() instanceof JwtValidationException invalid) {
            for (var error : invalid.getErrors()) {
                String text = Objects.requireNonNullElse(error.getDescription(), "");
                if (text.contains("expired") || text.contains("used before")) {
                    return "expired";
                }
                if (text.contains("iss")) {
                    return "issuer";
                }
                if (text.contains("aud")) {
                    return "audience";
                }
            }
            return "malformed";                 // a required claim missing
        }
        String text = String.valueOf(refused.getMessage()).toLowerCase(java.util.Locale.ROOT);
        if (text.contains("signature") || text.contains("algorithm") || text.contains("no matching key")) {
            return "signature";                 // a bad signature, a refused algorithm, or a key never published
        }
        return "malformed";                     // not a JWT
    }

    /**
     * Hands what the tools need to know about the caller through the MCP transport context: the user's "sub",
     * the client's "azp", the bank customer the user is ("customer_id", absent when the sign-in is not linked
     * to one), and the access token itself, which list_cards exchanges. Nothing here is ever logged.
     */
    @Bean
    McpTransportContextExtractor<ServerRequest> signedInUser() {
        return request -> request.principal()
                .filter(JwtAuthenticationToken.class::isInstance)
                .map(principal -> ((JwtAuthenticationToken) principal).getToken())
                .map(jwt -> {
                    Map<String, Object> caller = new HashMap<>();
                    caller.put(SignedInUser.SUBJECT, jwt.getSubject());
                    caller.put(SignedInUser.CLIENT, jwt.getClaimAsString("azp"));         // never absent: checked above
                    String customer = jwt.getClaimAsString("customer_id");
                    if (customer != null && !customer.isBlank()) {
                        caller.put(SignedInUser.CUSTOMER, customer);
                    }
                    caller.put(SignedInUser.TOKEN, jwt.getTokenValue());
                    // Section 12: the request's span, so a tool's outbound calls and audit records join its trace.
                    caller.put(SignedInUser.TRACE, Context.current());
                    return McpTransportContext.create(caller);
                })
                .orElse(McpTransportContext.EMPTY);
    }
}

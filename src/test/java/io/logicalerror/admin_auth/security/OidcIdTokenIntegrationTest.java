package io.logicalerror.admin_auth.security;

import io.logicalerror.admin_auth.security.signing.JwtSigningProperties;
import io.logicalerror.admin_auth.support.AbstractPostgresIntegrationTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.util.MultiValueMap;
import org.springframework.web.util.UriComponentsBuilder;
import org.testcontainers.shaded.com.fasterxml.jackson.databind.JsonNode;
import org.testcontainers.shaded.com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
public class OidcIdTokenIntegrationTest extends AbstractPostgresIntegrationTest {
    private static final String REDIRECT_URI = "http://localhost:12000/login/oauth2/code/admin-auth";
    private static final String CLIENT_SECRET = "test-oidc-client-secret";
    private static final String CODE_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    private static final String CODE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final String OIDC_SCOPE = "openid profile admin.read";
    private static final String OAUTH2_SCOPE = "admin.read";

    private String registeredClientId;
    private String clientId;

    private final MockMvc mockMvc;
    private final RegisteredClientRepository clientRepository;
    private final PasswordEncoder passwordEncoder;
    private final JdbcTemplate jdbcTemplate;
    private final KeyPair signingKeyPair;
    private final JwtSigningProperties jwtSigningProperties;
    private final OAuth2AuthorizationService authorizationService;

    @Autowired
    public OidcIdTokenIntegrationTest(MockMvc mockMvc, RegisteredClientRepository clientRepository, PasswordEncoder passwordEncoder, JdbcTemplate jdbcTemplate, KeyPair signingKeyPair, JwtSigningProperties jwtSigningProperties, OAuth2AuthorizationService authorizationService) {
        this.mockMvc = mockMvc;
        this.clientRepository = clientRepository;
        this.passwordEncoder = passwordEncoder;
        this.jdbcTemplate = jdbcTemplate;
        this.signingKeyPair = signingKeyPair;
        this.jwtSigningProperties = jwtSigningProperties;
        this.authorizationService = authorizationService;
    }

    @BeforeEach
    void registerOidcClient() {
        registeredClientId = UUID.randomUUID().toString();
        clientId = "test-oidc-client-" + UUID.randomUUID();

        RegisteredClient client = RegisteredClient
                .withId(registeredClientId)
                .clientId(clientId)
                .clientSecret(passwordEncoder.encode(CLIENT_SECRET))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUri(REDIRECT_URI)
                .scope(OidcScopes.OPENID)
                .scope(OidcScopes.PROFILE)
                .scope("admin.read")
                .clientSettings(ClientSettings.builder()
                        .requireProofKey(true)
                        .requireAuthorizationConsent(false)
                        .build())
                .tokenSettings(TokenSettings.builder()
                        .authorizationCodeTimeToLive(Duration.ofMinutes(5))
                        .accessTokenTimeToLive(Duration.ofMinutes(10))
                        .refreshTokenTimeToLive(Duration.ofDays(7))
                        .reuseRefreshTokens(true)
                        .build())
                .build();

        clientRepository.save(client);
    }

    @AfterEach
    void cleanup() {
        if (registeredClientId == null) {
            return;
        }

        jdbcTemplate.update(
                """
                        DELETE
                        FROM oauth2_authorization
                        WHERE registered_client_id = ?
                        """,
                registeredClientId
        );

        jdbcTemplate.update(
                """
                        DELETE
                        FROM oauth2_authorization_consent
                        WHERE registered_client_id = ?
                        """,
                registeredClientId
        );

        jdbcTemplate.update(
                """
                        DELETE
                        FROM oauth2_registered_client
                        WHERE id = ?
                        """,
                registeredClientId
        );
    }

    // ID Token 및 nonce 발급·검증 테스트
    @Test
    void shouldIssueAndValidateIdTokenWithNonce() throws Exception {
        String state = "state-" + UUID.randomUUID();
        String nonce = "nonce-" + UUID.randomUUID();

        String authorizationCode = requestAuthorizationCode(OIDC_SCOPE, state, nonce);

        JsonNode tokenResponse = exchangeAuthorizationCode(authorizationCode);
        assertThat(tokenResponse.path("access_token").asText()).isNotBlank();
        assertThat(tokenResponse.path("refresh_token").asText()).isNotBlank();
        assertThat(tokenResponse.path("scope").asText().split("\\s+"))
                .containsExactlyInAnyOrder(
                        OidcScopes.OPENID,
                        OidcScopes.PROFILE,
                        "admin.read"
                );

        Jwt idToken = validateIdToken(tokenResponse);
        assertThat(idToken.getClaimAsString("nonce")).isEqualTo(nonce);
    }

    @Test
    void shouldIssueIdTokenWithoutNonce() throws Exception {
        String state = "state-" + UUID.randomUUID();

        String authorizationCode = requestAuthorizationCode(OIDC_SCOPE, state, null);

        JsonNode tokenResponse = exchangeAuthorizationCode(authorizationCode);
        assertThat(tokenResponse.path("access_token").asText()).isNotBlank();
        assertThat(tokenResponse.path("refresh_token").asText()).isNotBlank();
        assertThat(tokenResponse.path("scope").asText().split("\\s+"))
                .containsExactlyInAnyOrder(
                        OidcScopes.OPENID,
                        OidcScopes.PROFILE,
                        "admin.read"
                );

        Jwt idToken = validateIdToken(tokenResponse);
        assertThat(idToken.getClaims()).doesNotContainKey("nonce");
    }

    @Test
    void shouldNotIssueIdTokenWithoutOpenidScope() throws Exception {
        String state = "state-" + UUID.randomUUID();

        String authorizationCode = requestAuthorizationCode(OAUTH2_SCOPE, state, null);

        JsonNode tokenResponse = exchangeAuthorizationCode(authorizationCode);
        assertThat(tokenResponse.path("access_token").asText()).isNotBlank();
        assertThat(tokenResponse.path("refresh_token").asText()).isNotBlank();
        assertThat(tokenResponse.path("scope").asText().split("\\s+"))
                .containsExactly("admin.read");

        assertThat(tokenResponse.has("id_token")).isFalse();
    }

    // ID Token 실패 시나리오 및 nonce 불일치 검증 테스트
    @Test
    void shouldRejectTokenRequestWithInvalidPkceVerifier() throws Exception {
        String state = "state-" + UUID.randomUUID();
        String nonce = "state-" + UUID.randomUUID();

        String authorizationCode = requestAuthorizationCode(OIDC_SCOPE, state, nonce);

        String invalidCodeVerifier = "a".repeat(43);

        MvcResult tokenResult = mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic(clientId, CLIENT_SECRET))
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .accept(MediaType.APPLICATION_JSON)
                                .param("grant_type", "authorization_code")
                                .param("code", authorizationCode)
                                .param("redirect_uri", REDIRECT_URI)
                                .param("code_verifier", invalidCodeVerifier)
                )
                .andExpect(status().isBadRequest())
                .andReturn();

        JsonNode errorResponse = new ObjectMapper().readTree(
                tokenResult.getResponse().getContentAsString()
        );
        assertThat(errorResponse.path("error").asText()).isEqualTo("invalid_grant");
        assertThat(errorResponse.has("access_token")).isFalse();
        assertThat(errorResponse.has("refresh_token")).isFalse();
        assertThat(errorResponse.has("id_token")).isFalse();
    }

    @Test
    void shouldRejectIdTokenWithMismatchedNonce() throws Exception {
        String firstState = "state-" + UUID.randomUUID();
        String firstNonce = "nonce-" + UUID.randomUUID();

        String firstAuthorizationCode = requestAuthorizationCode(OIDC_SCOPE, firstState, firstNonce);
        JsonNode firstTokenResponse = exchangeAuthorizationCode(firstAuthorizationCode);

        Jwt firstIdToken = validateIdToken(firstTokenResponse);

        String secondState = "state-" + UUID.randomUUID();
        String secondNonce = "nonce-" + UUID.randomUUID();

        String secondAuthorizationCode = requestAuthorizationCode(OIDC_SCOPE, secondState, secondNonce);
        JsonNode secondTokenResponse = exchangeAuthorizationCode(secondAuthorizationCode);

        Jwt secondIdToken = validateIdToken(secondTokenResponse);

        assertThat(firstIdToken.getClaimAsString("nonce")).isEqualTo(firstNonce);
        assertThat(secondIdToken.getClaimAsString("nonce")).isEqualTo(secondNonce);

        assertThat(firstIdToken).isNotEqualTo(secondIdToken);

        JwtClaimValidator<String> nonceValidator = new JwtClaimValidator<>(
                "nonce",
                secondNonce::equals
        );
        assertThat(nonceValidator.validate(secondIdToken).hasErrors()).isFalse();
        assertThat(nonceValidator.validate(firstIdToken).hasErrors()).isTrue();
    }

    // ID Token JDBC 영속성 및 전체 회귀 검증 테스트
    @Test
    void shouldPersistAndRetrieveIdToken() throws Exception {
        String state = "state-" + UUID.randomUUID();
        String nonce = "nonce-" + UUID.randomUUID();

        String authorizationCode = requestAuthorizationCode(OIDC_SCOPE, state, nonce);
        JsonNode tokenResponse = exchangeAuthorizationCode(authorizationCode);
        Jwt idToken = validateIdToken(tokenResponse);

        assertThat(idToken.getClaimAsString("nonce")).isEqualTo(nonce);

        String idTokenValue = tokenResponse.path("id_token").asText();
        String accessTokenValue = tokenResponse.path("access_token").asText();
        assertThat(accessTokenValue).isNotBlank();

        OAuth2Authorization authorization = authorizationService
                .findByToken(idTokenValue, new OAuth2TokenType(OidcParameterNames.ID_TOKEN));
        assertThat(authorization).isNotNull();
        assertThat(authorization.getRegisteredClientId()).isEqualTo(registeredClientId);
        assertThat(authorization.getPrincipalName()).isEqualTo("test-admin");
        assertThat(authorization.getAuthorizationGrantType()).isEqualTo(AuthorizationGrantType.AUTHORIZATION_CODE);

        OAuth2Authorization.Token<OidcIdToken> storedIdToken = authorization.getToken(OidcIdToken.class);
        assertThat(storedIdToken).isNotNull();
        assertThat(storedIdToken.isActive()).isTrue();

        OidcIdToken retrievedIdToken = storedIdToken.getToken();
        assertThat(retrievedIdToken.getTokenValue()).isEqualTo(idTokenValue);
        assertThat(retrievedIdToken.getSubject()).isEqualTo("test-admin");
        assertThat(retrievedIdToken.getAudience()).containsExactly(clientId);
        assertThat(retrievedIdToken.getClaimAsString("nonce")).isEqualTo(nonce);
        assertThat(retrievedIdToken.getIssuedAt()).isNotNull();
        assertThat(retrievedIdToken.getExpiresAt()).isAfter(retrievedIdToken.getIssuedAt());

        OAuth2Authorization accessTokenAuthorization = authorizationService
                .findByToken(accessTokenValue, OAuth2TokenType.ACCESS_TOKEN);
        assertThat(accessTokenAuthorization).isNotNull();
        assertThat(accessTokenAuthorization.getId()).isEqualTo(authorization.getId());

        Integer rowCount = jdbcTemplate.queryForObject(
                """
                        SELECT COUNT(*)
                        FROM oauth2_authorization
                        WHERE id = ?
                          AND registered_client_id = ?
                          AND oidc_id_token_value = ?
                        """,
                Integer.class,
                authorization.getId(),
                registeredClientId,
                idTokenValue
        );
        assertThat(rowCount).isEqualTo(1);
    }

    private String requestAuthorizationCode(String scope, String state, String nonce) throws Exception {
        MockHttpServletRequestBuilder requestBuilder =
                get("/oauth2/authorize")
                        .accept(MediaType.TEXT_HTML)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", clientId)
                        .queryParam("redirect_uri", REDIRECT_URI)
                        .queryParam("scope", scope)
                        .queryParam("state", state)
                        .queryParam("code_challenge", CODE_CHALLENGE)
                        .queryParam("code_challenge_method", "S256");

        if (nonce != null) {
            requestBuilder.queryParam("nonce", nonce);
        }

        MvcResult authorizationRequest = mockMvc.perform(requestBuilder)
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login"))
                .andReturn();

        MockHttpSession loginSession = (MockHttpSession) authorizationRequest
                .getRequest()
                .getSession(false);
        assertThat(loginSession).isNotNull();

        MvcResult loginResult = mockMvc.perform(
                        post("/login")
                                .session(loginSession)
                                .with(csrf())
                                .param("username", "test-admin")
                                .param("password", "test-password")
                )
                .andExpect(status().is3xxRedirection())
                .andReturn();

        String savedRequestUrl = loginResult.getResponse().getRedirectedUrl();
        assertThat(savedRequestUrl).isNotNull();

        URI savedRequestUri = URI.create(savedRequestUrl);
        assertThat(savedRequestUri.getPath()).isEqualTo("/oauth2/authorize");

        MockHttpSession authenticatedSession = (MockHttpSession) loginResult
                .getRequest()
                .getSession(false);

        MvcResult authorizationResult = mockMvc.perform(
                        get(savedRequestUri)
                                .session(Objects.requireNonNull(authenticatedSession))
                                .accept(MediaType.TEXT_HTML)
                )
                .andExpect(status().is3xxRedirection())
                .andReturn();

        String callbackUrl = authorizationResult.getResponse().getRedirectedUrl();
        assertThat(callbackUrl).isNotNull().startsWith(REDIRECT_URI + "?");

        MultiValueMap<String, String> callbackParameters = UriComponentsBuilder
                .fromUriString(callbackUrl)
                .build()
                .getQueryParams();
        assertThat(callbackParameters.getFirst("state")).isEqualTo(state);
        assertThat(callbackParameters.getFirst("error")).isNull();

        String authorizationCode = callbackParameters.getFirst("code");
        assertThat(authorizationCode).isNotBlank();

        return authorizationCode;
    }

    private JsonNode exchangeAuthorizationCode(String authorizationCode) throws Exception {
        MvcResult tokenResult = mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic(clientId, CLIENT_SECRET))
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .accept(MediaType.APPLICATION_JSON)
                                .param("grant_type", "authorization_code")
                                .param("code", authorizationCode)
                                .param("redirect_uri", REDIRECT_URI)
                                .param("code_verifier", CODE_VERIFIER)
                )
                .andExpect(status().isOk())
                .andReturn();

        return new ObjectMapper().readTree(
                tokenResult.getResponse().getContentAsString()
        );
    }

    private Jwt validateIdToken(JsonNode tokenResponse) {
        String idTokenValue = tokenResponse.path("id_token").asText();
        assertThat(idTokenValue).isNotBlank();

        Jwt idToken = decodeAndVerifyIdToken(idTokenValue);

        assertThat(idToken.getHeaders().get("alg")).isEqualTo("RS256");
        assertThat(idToken.getHeaders().get("kid")).isEqualTo(jwtSigningProperties.keyId());
        assertThat(idToken.getIssuer()).hasToString(jwtSigningProperties.issuer());
        assertThat(idToken.getSubject()).isEqualTo("test-admin");
        assertThat(idToken.getAudience()).containsExactly(clientId);

        assertThat(idToken.getIssuedAt()).isNotNull();
        assertThat(idToken.getExpiresAt()).isNotNull();
        assertThat(idToken.getExpiresAt()).isAfter(idToken.getIssuedAt());
        assertThat(idToken.getExpiresAt()).isAfter(Instant.now());

        return idToken;
    }

    private Jwt decodeAndVerifyIdToken(String idTokenValue) {
        RSAPublicKey publicKey = (RSAPublicKey) signingKeyPair.getPublic();

        NimbusJwtDecoder decoder = NimbusJwtDecoder
                .withPublicKey(publicKey)
                .signatureAlgorithm(SignatureAlgorithm.RS256)
                .build();

        decoder.setJwtValidator(
                JwtValidators.createDefaultWithIssuer(jwtSigningProperties.issuer())
        );

        return decoder.decode(idTokenValue);
    }
}

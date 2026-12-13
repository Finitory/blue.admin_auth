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
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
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
import org.springframework.util.MultiValueMap;
import org.springframework.web.util.UriComponentsBuilder;
import org.testcontainers.shaded.com.fasterxml.jackson.databind.JsonNode;
import org.testcontainers.shaded.com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
public class OAuth2FormLoginIntegrationTest extends AbstractPostgresIntegrationTest {

    private static final String REDIRECT_URI = "http://localhost:12000/login/oauth2/code/admin-auth";
    private static final String CODE_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    private static final String CODE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    private final MockMvc mockMvc;
    private final RegisteredClientRepository clientRepository;
    private final PasswordEncoder passwordEncoder;
    private final JdbcTemplate jdbcTemplate;
    private final KeyPair signingKeyPair;
    private final JwtSigningProperties jwtSigningProperties;
    private final OAuth2AuthorizationService authorizationService;

    private String registeredClientId;
    private String clientId;

    @Autowired
    public OAuth2FormLoginIntegrationTest(MockMvc mockMvc, RegisteredClientRepository clientRepository, PasswordEncoder passwordEncoder, JdbcTemplate jdbcTemplate, KeyPair signingKeyPair, JwtSigningProperties jwtSigningProperties, OAuth2AuthorizationService authorizationService) {
        this.mockMvc = mockMvc;
        this.clientRepository = clientRepository;
        this.passwordEncoder = passwordEncoder;
        this.jdbcTemplate = jdbcTemplate;
        this.signingKeyPair = signingKeyPair;
        this.jwtSigningProperties = jwtSigningProperties;
        this.authorizationService = authorizationService;
    }

    @BeforeEach
    void registerClient() {
        registeredClientId = UUID.randomUUID().toString();
        clientId = "test-bff-" + UUID.randomUUID();

        RegisteredClient client = RegisteredClient
                .withId(registeredClientId)
                .clientId(clientId)
                .clientSecret(passwordEncoder.encode("test-bff-secret"))
                .clientAuthenticationMethod(
                        ClientAuthenticationMethod.CLIENT_SECRET_BASIC
                )
                .authorizationGrantType(
                        AuthorizationGrantType.AUTHORIZATION_CODE
                )
                .redirectUri(REDIRECT_URI)
                .scope("admin.read")
                .clientSettings(ClientSettings.builder()
                        .requireProofKey(true)
                        .requireAuthorizationConsent(false)
                        .build()
                )
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(Duration.ofMinutes(10))
                        .build())
                .build();

        clientRepository.save(client);
    }

    @AfterEach
    void cleanUp() {
        if (registeredClientId == null) {
            return;
        }

        jdbcTemplate.update(
                """
                        DELETE
                        FROM admin_auth_db.public.oauth2_authorization
                        WHERE registered_client_id = ?
                        """,
                registeredClientId
        );

        jdbcTemplate.update(
                """
                        DELETE
                        FROM admin_auth_db.public.oauth2_authorization_consent
                        WHERE registered_client_id = ?
                        """,
                registeredClientId
        );

        jdbcTemplate.update(
                """
                        DELETE
                        FROM admin_auth_db.public.oauth2_registered_client
                        WHERE id = ?
                        """,
                registeredClientId
        );
    }

    // 실제 Form Login 및 Session 연동 검증 테스트
    @Test
    void shouldResumeAuthorizationAfterRealFormLogin() throws Exception {

        String state = "state-" + UUID.randomUUID();

        MvcResult authorizationRequest = mockMvc.perform(
                        get("/oauth2/authorize")
                                .accept(MediaType.TEXT_HTML)
                                .queryParam("response_type", "code")
                                .queryParam("client_id", clientId)
                                .queryParam("redirect_uri", REDIRECT_URI)
                                .queryParam("scope", "admin.read")
                                .queryParam("state", state)
                                .queryParam("code_challenge", CODE_CHALLENGE)
                                .queryParam("code_challenge_method", "S256")
                )
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrlPattern("**/login"))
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
        assertThat(authenticatedSession).isNotNull();

        String requestPath = savedRequestUri.getRawPath()
                + "?"
                + savedRequestUri.getRawQuery();

        MvcResult codeResult = mockMvc.perform(
                        get(requestPath)
                                .session(authenticatedSession)
                                .accept(MediaType.TEXT_HTML)
                )
                .andExpect(status().is3xxRedirection())
                .andReturn();

        String callbackUrl = codeResult.getResponse().getRedirectedUrl();
        assertThat(callbackUrl).isNotNull();
        assertThat(callbackUrl).startsWith(REDIRECT_URI + "?");

        MultiValueMap<String, String> queryParam = UriComponentsBuilder
                .fromUriString(callbackUrl)
                .build()
                .getQueryParams();
        assertThat(queryParam.getFirst("code")).isNotBlank();
        assertThat(queryParam.getFirst("state")).isEqualTo(state);
        assertThat(queryParam.getFirst("error")).isNull();
    }

    // Authorization Code + PKCE Token 교환 테스트
    // + 발급 JWT 검증 테스트
    // + JDBC Authorization 영속성 검증 테스트
    @Test
    void shouldExchangeAuthorizationCodeForAccessTokenWithPKCE() throws Exception {
        // Authorization Code + PKCE Token 교환 테스트
        String authorizationCode = issueAuthorizationCode();

        MvcResult tokenResult = mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic(clientId, "test-bff-secret"))
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .accept(MediaType.APPLICATION_JSON)
                                .param("grant_type", "authorization_code")
                                .param("code", authorizationCode)
                                .param("redirect_uri", REDIRECT_URI)
                                .param("code_verifier", CODE_VERIFIER)
                )
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(
                        MediaType.APPLICATION_JSON
                ))
                .andReturn();

        ObjectMapper objectMapper = new ObjectMapper();

        JsonNode response = objectMapper.readTree(
                tokenResult.getResponse().getContentAsString()
        );
        assertThat(response.path("access_token").asText()).isNotBlank();
        assertThat(response.path("token_type").asText()).isEqualToIgnoringCase("Bearer");
        assertThat(response.path("expires_in").asLong()).isPositive();
        assertThat(response.path("scope").asText()).contains("admin.read");
        assertThat(response.hasNonNull("error")).isFalse();

        // + 발급 JWT 검증 테스트
        String accessToken = response.path("access_token").asText();

        Jwt token = decodeAndVerifyJwt(accessToken);

        assertThat(token.getHeaders().get("alg")).isEqualTo("RS256");
        assertThat(token.getHeaders().get("kid")).isEqualTo(jwtSigningProperties.keyId());

        assertThat(token.getIssuer()).hasToString(jwtSigningProperties.issuer());

        assertThat(token.getSubject()).isEqualTo("test-admin");

        assertThat(token.getClaimAsStringList("scope")).contains("admin.read");

        assertThat(token.getIssuedAt()).isNotNull();
        assertThat(token.getExpiresAt()).isNotNull();
        assertThat(token.getExpiresAt()).isAfter(Instant.now());
        assertThat(token.getExpiresAt()).isAfter(token.getIssuedAt());

        Duration tokenLifetime = Duration.between(
                token.getIssuedAt(),
                token.getExpiresAt()
        );
        assertThat(tokenLifetime).isBetween(
                Duration.ofMinutes(9),
                Duration.ofMinutes(11)
        );

        // + JDBC Authorization 영속성 검증 테스트
        OAuth2Authorization authorization = authorizationService.findByToken(
                accessToken,
                OAuth2TokenType.ACCESS_TOKEN
        );
        assertThat(authorization).isNotNull();
        assertThat(authorization.getPrincipalName()).isEqualTo("test-admin");
        assertThat(authorization.getAuthorizationGrantType()).isEqualTo(AuthorizationGrantType.AUTHORIZATION_CODE);
        assertThat(authorization.getAuthorizedScopes()).contains("admin.read");

        OAuth2Authorization reloaded = authorizationService.findById(authorization.getId());
        assertThat(reloaded).isNotNull();
        assertThat(reloaded.getRegisteredClientId()).isEqualTo(registeredClientId);

        Integer rowCount = jdbcTemplate.queryForObject(
                """
                        SELECT COUNT(*)
                        FROM oauth2_authorization
                        WHERE id = ? AND registered_client_id = ?
                        """,
                Integer.class,
                authorization.getId(),
                registeredClientId
        );
        assertThat(rowCount).isEqualTo(1);

        OAuth2Authorization.Token<OAuth2AccessToken> storedAccessToken = authorization.getAccessToken();
        assertThat(storedAccessToken).isNotNull();
        assertThat(storedAccessToken.getToken().getTokenValue()).isEqualTo(accessToken);
        assertThat(storedAccessToken.isActive()).isTrue();
        assertThat(storedAccessToken.isInvalidated()).isFalse();
        assertThat(storedAccessToken.getToken().getScopes()).contains("admin.read");
    }

    private String issueAuthorizationCode() throws Exception {
        String state = "state-" + UUID.randomUUID();

        MvcResult mvcResult = mockMvc.perform(
                        get("/oauth2/authorize")
                                .with(user("test-admin").roles("admin"))
                                .accept(MediaType.TEXT_HTML)
                                .queryParam("response_type", "code")
                                .queryParam("client_id", clientId)
                                .queryParam("redirect_uri", REDIRECT_URI)
                                .queryParam("scope", "admin.read")
                                .queryParam("state", state)
                                .queryParam("code_challenge", CODE_CHALLENGE)
                                .queryParam("code_challenge_method", "S256")
                )
                .andExpect(status().is3xxRedirection())
                .andReturn();

        String location = mvcResult.getResponse().getRedirectedUrl();
        assertThat(location).isNotNull();
        assertThat(location).startsWith(REDIRECT_URI + "?");

        MultiValueMap<String, String> params = UriComponentsBuilder
                .fromUriString(location)
                .build()
                .getQueryParams();
        assertThat(params.getFirst("state")).isEqualToIgnoringCase(state);
        assertThat(params.getFirst("error")).isNull();

        String code = params.getFirst("code");
        assertThat(code).isNotBlank();

        return code;
    }


    // OAuth2 실패 및 보안 시나리오 검증 테스트
    @Test
    void shouldRejectInvalidPkceVerifier() throws Exception {
        String code = issueAuthorizationCode();

        mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic(clientId, "test-bff-secret"))
                                .contentType(MediaType.APPLICATION_JSON)
                                .accept(MediaType.APPLICATION_JSON)
                                .param("grant_type", "authorization_code")
                                .param("code", code)
                                .param("redirect_uri", REDIRECT_URI)
                                .param(
                                        "code_verifier",
                                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                )
                )
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_grant"))
                .andExpect(jsonPath("$.access_token").doesNotExist());
    }

    @Test
    void shouldRejectInvalidClientSecret() throws Exception {
        String code = issueAuthorizationCode();

        mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic(clientId, "wrong-client-secret"))
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .accept(MediaType.APPLICATION_JSON)
                                .param("grant_type", "authorization_code")
                                .param("code", code)
                                .param("redirect_uri", REDIRECT_URI)
                                .param("code_verifier", CODE_VERIFIER)
                )
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_client"))
                .andExpect(jsonPath("$.access_token").doesNotExist());
    }

    @Test
    void shouldRejectMismatchedRedirectUri() throws Exception {
        String code = issueAuthorizationCode();

        mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic(clientId, "test-bff-secret"))
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .accept(MediaType.APPLICATION_JSON)
                                .param("grant_type", "authorization_code")
                                .param("code", code)
                                .param(
                                        "redirect_uri",
                                        "http://localhost:12000/other-callback"
                                )
                                .param("code_verifier", CODE_VERIFIER)
                )
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_grant"))
                .andExpect(jsonPath("$.access_token").doesNotExist());
    }

    @Test
    void shouldRejectReusedAuthorizationCode() throws Exception {
        String code = issueAuthorizationCode();

        mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic(clientId, "test-bff-secret"))
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .accept(MediaType.APPLICATION_JSON)
                                .param("grant_type", "authorization_code")
                                .param("code", code)
                                .param("redirect_uri", REDIRECT_URI)
                                .param("code_verifier", CODE_VERIFIER)
                )
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").isNotEmpty());

        mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic(clientId, "test-bff-secret"))
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .accept(MediaType.APPLICATION_JSON)
                                .param("grant_type", "authorization_code")
                                .param("code", code)
                                .param("redirect_uri", REDIRECT_URI)
                                .param("code_verifier", CODE_VERIFIER)
                )
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_grant"))
                .andExpect(jsonPath("$.access_token").doesNotExist());
    }

    @Test
    void shouldRejectAuthorizationRequestWithoutPkce() throws Exception {
        String state = "state-" + UUID.randomUUID();

        MvcResult mvcResult = mockMvc.perform(
                        get("/oauth2/token")
                                .with(user("test-admin").roles("admin"))
                                .accept(MediaType.TEXT_HTML)
                                .queryParam("response_type", "code")
                                .queryParam("client_id", clientId)
                                .queryParam("redirect_uri", REDIRECT_URI)
                                .queryParam("scope", "admin.read")
                                .queryParam("state", state)
                )
                .andReturn();
        assertThat(mvcResult.getResponse().getStatus()).isBetween(400, 499);

        String location = mvcResult.getResponse().getRedirectedUrl();
        assertThat(location == null || !location.contains("code=")).isTrue();
    }

    @Test
    void shouldRejectUnregisteredRedirectUri() throws Exception {
        String unregisteredUri = "https://attacker.example/callback";

        MvcResult mvcResult = mockMvc.perform(
                        get("/oauth2/authorize")
                                .with(user("test-admin").roles("admin"))
                                .accept(MediaType.TEXT_HTML)
                                .queryParam("response_type", "code")
                                .queryParam("client_id", clientId)
                                .queryParam("redirect_uri", unregisteredUri)
                                .queryParam("scope", "admin.read")
                                .queryParam("state", "test-state")
                                .queryParam("code_challenge", CODE_CHALLENGE)
                                .queryParam("code_challenge_method", "S256")
                )
                .andExpect(status().isBadRequest())
                .andReturn();

        assertThat(mvcResult.getResponse().getRedirectedUrl()).isNull();        assertThat(mvcResult.getResponse().getRedirectedUrl()).isNull();
    }

    private Jwt decodeAndVerifyJwt(String accessToken) {
        RSAPublicKey publicKey = (RSAPublicKey) signingKeyPair.getPublic();

        NimbusJwtDecoder decoder = NimbusJwtDecoder
                .withPublicKey(publicKey)
                .signatureAlgorithm(SignatureAlgorithm.RS256)
                .build();

        decoder.setJwtValidator(
                JwtValidators.createDefaultWithIssuer(jwtSigningProperties.issuer())
        );

        return decoder.decode(accessToken);
    }


}

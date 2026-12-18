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
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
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
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class OidcIdTokenIntegrationTest extends AbstractPostgresIntegrationTest {

    private static final String REDIRECT_URI =
            "http://localhost:12000/login/oauth2/code/admin-auth";

    private static final String CLIENT_SECRET = "test-oidc-client-secret";

    private static final String CODE_CHALLENGE =
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    private static final String CODE_VERIFIER =
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    private final MockMvc mockMvc;
    private final RegisteredClientRepository clientRepository;
    private final PasswordEncoder passwordEncoder;
    private final JdbcTemplate jdbcTemplate;
    private final KeyPair signingKeyPair;
    private final JwtSigningProperties jwtSigningProperties;

    private String registeredClientId;
    private String clientId;

    @Autowired
    OidcIdTokenIntegrationTest(
            MockMvc mockMvc,
            RegisteredClientRepository clientRepository,
            PasswordEncoder passwordEncoder,
            JdbcTemplate jdbcTemplate,
            KeyPair signingKeyPair,
            JwtSigningProperties jwtSigningProperties
    ) {
        this.mockMvc = mockMvc;
        this.clientRepository = clientRepository;
        this.passwordEncoder = passwordEncoder;
        this.jdbcTemplate = jdbcTemplate;
        this.signingKeyPair = signingKeyPair;
        this.jwtSigningProperties = jwtSigningProperties;
    }

    @BeforeEach
    void registerOidcClient() {
        registeredClientId = UUID.randomUUID().toString();
        clientId = "test-oidc-client-" + UUID.randomUUID();

        RegisteredClient client = RegisteredClient
                .withId(registeredClientId)
                .clientId(clientId)
                .clientSecret(passwordEncoder.encode(CLIENT_SECRET))
                .clientAuthenticationMethod(
                        ClientAuthenticationMethod.CLIENT_SECRET_BASIC
                )
                .authorizationGrantType(
                        AuthorizationGrantType.AUTHORIZATION_CODE
                )
                .authorizationGrantType(
                        AuthorizationGrantType.REFRESH_TOKEN
                )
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

    // ID Token 및 nonce 발급·검증 테스트
    @Test
    void shouldIssueAndValidateIdTokenWithNonce() throws Exception {
        String state = "state-" + UUID.randomUUID();
        String nonce = "nonce-" + UUID.randomUUID();

        String authorizationCode = requestAuthorizationCode(state, nonce);
        JsonNode tokenResponse = exchangeAuthorizationCode(authorizationCode);

        assertThat(tokenResponse.path("access_token").asText())
                .isNotBlank();
        assertThat(tokenResponse.path("refresh_token").asText())
                .isNotBlank();
        assertThat(tokenResponse.path("id_token").asText())
                .isNotBlank();
        assertThat(tokenResponse.path("scope").asText())
                .contains(OidcScopes.OPENID);

        Jwt idToken = decodeAndVerifyIdToken(
                tokenResponse.path("id_token").asText()
        );

        assertThat(idToken.getHeaders().get("alg"))
                .isEqualTo("RS256");
        assertThat(idToken.getHeaders().get("kid"))
                .isEqualTo(jwtSigningProperties.keyId());

        assertThat(idToken.getIssuer())
                .hasToString(jwtSigningProperties.issuer());
        assertThat(idToken.getSubject())
                .isEqualTo("test-admin");
        assertThat(idToken.getAudience())
                .containsExactly(clientId);

        assertThat(idToken.getIssuedAt()).isNotNull();
        assertThat(idToken.getExpiresAt()).isNotNull();
        assertThat(idToken.getExpiresAt())
                .isAfter(idToken.getIssuedAt());
        assertThat(idToken.getExpiresAt())
                .isAfter(Instant.now());

        assertThat(idToken.getClaimAsString("nonce"))
                .isEqualTo(nonce);
    }

    private String requestAuthorizationCode(
            String state,
            String nonce
    ) throws Exception {
        MvcResult authorizationRequest = mockMvc.perform(
                        get("/oauth2/authorize")
                                .accept(MediaType.TEXT_HTML)
                                .queryParam("response_type", "code")
                                .queryParam("client_id", clientId)
                                .queryParam("redirect_uri", REDIRECT_URI)
                                .queryParam(
                                        "scope",
                                        "openid profile admin.read"
                                )
                                .queryParam("state", state)
                                .queryParam("nonce", nonce)
                                .queryParam("code_challenge", CODE_CHALLENGE)
                                .queryParam("code_challenge_method", "S256")
                )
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

        String savedRequestUrl =
                loginResult.getResponse().getRedirectedUrl();

        assertThat(savedRequestUrl).isNotNull();

        URI savedRequestUri = URI.create(savedRequestUrl);

        assertThat(savedRequestUri.getPath())
                .isEqualTo("/oauth2/authorize");

        MockHttpSession authenticatedSession =
                (MockHttpSession) loginResult
                        .getRequest()
                        .getSession(false);

        assertThat(authenticatedSession).isNotNull();


        MvcResult authorizationResult = mockMvc.perform(
                        get(savedRequestUri)
                                .session(authenticatedSession)
                                .accept(MediaType.TEXT_HTML)
                )
                .andExpect(status().is3xxRedirection())
                .andReturn();

        String callbackUrl =
                authorizationResult.getResponse().getRedirectedUrl();

        assertThat(callbackUrl)
                .isNotNull()
                .startsWith(REDIRECT_URI + "?");

        MultiValueMap<String, String> callbackParameters =
                UriComponentsBuilder
                        .fromUriString(callbackUrl)
                        .build()
                        .getQueryParams();

        assertThat(callbackParameters.getFirst("state"))
                .isEqualTo(state);
        assertThat(callbackParameters.getFirst("error"))
                .isNull();

        String authorizationCode =
                callbackParameters.getFirst("code");

        assertThat(authorizationCode)
                .isNotBlank();

        return authorizationCode;
    }

    private JsonNode exchangeAuthorizationCode(
            String authorizationCode
    ) throws Exception {
        MvcResult tokenResult = mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic(clientId, CLIENT_SECRET))
                                .contentType(
                                        MediaType.APPLICATION_FORM_URLENCODED
                                )
                                .accept(MediaType.APPLICATION_JSON)
                                .param(
                                        "grant_type",
                                        "authorization_code"
                                )
                                .param("code", authorizationCode)
                                .param("redirect_uri", REDIRECT_URI)
                                .param("code_verifier", CODE_VERIFIER)
                )
                .andExpect(status().isOk())
                .andReturn();

        ObjectMapper objectMapper = new ObjectMapper();

        return objectMapper.readTree(
                tokenResult.getResponse().getContentAsString()
        );
    }

    private Jwt decodeAndVerifyIdToken(String idTokenValue) {
        RSAPublicKey publicKey =
                (RSAPublicKey) signingKeyPair.getPublic();

        NimbusJwtDecoder decoder = NimbusJwtDecoder
                .withPublicKey(publicKey)
                .signatureAlgorithm(SignatureAlgorithm.RS256)
                .build();

        decoder.setJwtValidator(
                JwtValidators.createDefaultWithIssuer(
                        jwtSigningProperties.issuer()
                )
        );

        return decoder.decode(idTokenValue);
    }
}
package io.logicalerror.admin_auth.security;

import io.logicalerror.admin_auth.security.signing.JwtSigningProperties;
import io.logicalerror.admin_auth.support.AbstractPostgresIntegrationTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.shaded.com.fasterxml.jackson.databind.JsonNode;
import org.testcontainers.shaded.com.fasterxml.jackson.databind.ObjectMapper;

import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
public class OAuth2ClientCredentialsIntegrationTest extends AbstractPostgresIntegrationTest {

    private static final String CLIENT_SECRET = "test-service-secret";

    private final MockMvc mockMvc;
    private final RegisteredClientRepository clientRepository;
    private final OAuth2AuthorizationService authorizationService;
    private final PasswordEncoder passwordEncoder;
    private final JdbcTemplate jdbcTemplate;
    private final KeyPair signingKeyPair;
    private final JwtSigningProperties jwtSigningProperties;

    private final List<String> createdClientIds = new ArrayList<>();

    private String registeredClientId;
    private String clientId;

    @Autowired
    public OAuth2ClientCredentialsIntegrationTest(MockMvc mockMvc, RegisteredClientRepository clientRepository, OAuth2AuthorizationService authorizationService, PasswordEncoder passwordEncoder, JdbcTemplate jdbcTemplate, KeyPair signingKeyPair, JwtSigningProperties jwtSigningProperties) {
        this.mockMvc = mockMvc;
        this.clientRepository = clientRepository;
        this.authorizationService = authorizationService;
        this.passwordEncoder = passwordEncoder;
        this.jdbcTemplate = jdbcTemplate;
        this.signingKeyPair = signingKeyPair;
        this.jwtSigningProperties = jwtSigningProperties;
    }


    @BeforeEach
    void registerServiceClient() {
        registeredClientId = UUID.randomUUID().toString();
        clientId = "test-service-" + UUID.randomUUID();

        RegisteredClient registeredClient = RegisteredClient
                .withId(registeredClientId)
                .clientId(clientId)
                .clientSecret(passwordEncoder.encode(CLIENT_SECRET))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .scope("service.read")
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(Duration.ofMinutes(10))
                        .build())
                .build();

        clientRepository.save(registeredClient);
        createdClientIds.add(registeredClientId);
    }

    @AfterEach
    void cleanUp() {
        for (String id : createdClientIds) {
            jdbcTemplate.update(
                    """
                            DELETE FROM oauth2_authorization
                            WHERE registered_client_id = ?
                            """,
                    id
            );

            jdbcTemplate.update(
                    """
                            DELETE FROM oauth2_authorization_consent
                            WHERE registered_client_id = ?
                            """,
                    id
            );

            jdbcTemplate.update(
                    """
                            DELETE FROM oauth2_registered_client
                            WHERE id = ?
                            """,
                    id
            );
        }

        createdClientIds.clear();
    }

    private Jwt decodeAndVerifyJwt(String token) {
        RSAPublicKey publicKey = (RSAPublicKey) signingKeyPair.getPublic();

        NimbusJwtDecoder decoder = NimbusJwtDecoder
                .withPublicKey(publicKey)
                .signatureAlgorithm(SignatureAlgorithm.RS256)
                .build();

        decoder.setJwtValidator(
                JwtValidators.createDefaultWithIssuer(jwtSigningProperties.issuer())
        );

        return decoder.decode(token);
    }

    // Client Credentials Grant 검증 테스트
    @Test
    void shouldIssueClientCredentialAccessToken() throws Exception {
        MvcResult mvcResult = mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic(clientId, CLIENT_SECRET))
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .accept(MediaType.APPLICATION_JSON)
                                .param("grant_type", "client_credentials")
                                .param("scope", "service.read")
                )
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").isNotEmpty())
                .andExpect(jsonPath("$.token_type").value("Bearer"))
                .andExpect(jsonPath("$.expires_in").isNumber())
                .andExpect(jsonPath("$.refresh_token").doesNotExist())
                .andReturn();

        JsonNode response = new ObjectMapper().readTree(
                mvcResult.getResponse().getContentAsString()
        );

        String accessToken = response.path("access_token").asText();

        Jwt jwt = decodeAndVerifyJwt(accessToken);

        assertThat(jwt.getHeaders().get("alg")).isEqualTo("RS256");
        assertThat(jwt.getHeaders().get("kid")).isEqualTo(jwtSigningProperties.keyId());

        assertThat(jwt.getIssuer()).hasToString(jwtSigningProperties.issuer());
        assertThat(jwt.getSubject()).isEqualTo(clientId);
        assertThat(jwt.getClaimAsStringList("scope")).containsExactly("service.read");
        assertThat(jwt.getIssuedAt()).isNotNull();
        assertThat(jwt.getExpiresAt()).isAfter(Instant.now());

        assertThat(Duration.between(
                jwt.getIssuedAt(),
                jwt.getExpiresAt()
        )).isEqualTo(Duration.ofMinutes(10));

        OAuth2Authorization authorization = authorizationService.findByToken(
                accessToken,
                OAuth2TokenType.ACCESS_TOKEN
        );
        assertThat(authorization).isNotNull();
        assertThat(authorization.getRegisteredClientId()).isEqualTo(registeredClientId);
        assertThat(authorization.getPrincipalName()).isEqualTo(clientId);
        assertThat(authorization.getAuthorizationGrantType()).isEqualTo(AuthorizationGrantType.CLIENT_CREDENTIALS);
        assertThat(authorization.getAuthorizedScopes()).containsExactly("service.read");
        assertThat(authorization.getAccessToken()).isNotNull();
        assertThat(authorization.getAccessToken().isActive()).isTrue();
        assertThat(authorization.getRefreshToken()).isNull();
    }

    @Test
    void shouldRejectInvalidClientSecret() throws Exception {
        mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic(clientId, "wrong-secret"))
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .accept(MediaType.APPLICATION_JSON)
                                .param("grant_type", "client_credentials")
                                .param("scope", "service.read")
                )
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_client"))
                .andExpect(jsonPath("$.access_token").doesNotExist());
    }

    @Test
    void shouldRejectUnauthorizedScope() throws Exception {
        mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic(clientId, CLIENT_SECRET))
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .accept(MediaType.APPLICATION_JSON)
                                .param("grant_type", "client_credentials")
                                .param("scope", "admin.write")
                )
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_scope"))
                .andExpect(jsonPath("$.access_token").doesNotExist());
    }

    @Test
    void shouldRejectClientCredentialsForAuthorizationCodeOnlyClient() throws Exception {
        String bffId = UUID.randomUUID().toString();
        String bffClientId = "test-bff-" + UUID.randomUUID();

        RegisteredClient bff = RegisteredClient
                .withId(bffId)
                .clientId(bffClientId)
                .clientSecret(passwordEncoder.encode("test-bff-secret"))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("http://localhost:12000/login/oauth2/code/admin-auth")
                .scope("admin.read")
                .build();

        clientRepository.save(bff);
        createdClientIds.add(bffId);

        mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic(bffClientId, "test-bff-secret"))
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .accept(MediaType.APPLICATION_JSON)
                                .param("grant_type", "client_credentials")
                                .param("scope", "admin.read")
                )
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("unauthorized_client"))
                .andExpect(jsonPath("$.access_token").doesNotExist());
    }

    // Client Credentials Access Token의 userinfo 접근 차단 테스트
    @Test
    void shouldRejectUserinfoRequestWithClientCredentialAccessToken() throws Exception {
        MvcResult mvcResult = mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic(clientId, CLIENT_SECRET))
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .accept(MediaType.APPLICATION_JSON)
                                .param("grant_type", "client_credentials")
                                .param("scope", "service.read")
                )
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").isNotEmpty())
                .andExpect(jsonPath("$.id_token").doesNotExist())
                .andReturn();

        JsonNode response = new ObjectMapper().readTree(
                mvcResult.getResponse().getContentAsString()
        );

        String accessToken = response.path("access_token").asText();
        assertThat(accessToken).isNotBlank();

        Jwt jwt = decodeAndVerifyJwt(accessToken);
        assertThat(jwt.getSubject()).isEqualTo(clientId);
        assertThat(jwt.getClaimAsStringList("scope")).containsExactly("service.read");

        OAuth2Authorization authorization = authorizationService.findByToken(
                accessToken,
                OAuth2TokenType.ACCESS_TOKEN
        );
        assertThat(authorization).isNotNull();
        assertThat(authorization.getAuthorizationGrantType()).isEqualTo(AuthorizationGrantType.CLIENT_CREDENTIALS);
        assertThat(authorization.getAccessToken()).isNotNull();
        assertThat(authorization.getAccessToken().isActive()).isTrue();

        mockMvc.perform(
                        get("/userinfo")
                                .header(
                                        HttpHeaders.AUTHORIZATION,
                                        "Bearer " + accessToken
                                )
                                .accept(MediaType.APPLICATION_JSON)
                )
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("insufficient_scope"))
                .andExpect(jsonPath("$.sub").doesNotExist());
    }
}

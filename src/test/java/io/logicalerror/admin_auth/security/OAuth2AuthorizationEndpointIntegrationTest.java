package io.logicalerror.admin_auth.security;


import io.logicalerror.admin_auth.support.AbstractPostgresIntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.MultiValueMap;
import org.springframework.web.util.UriComponentsBuilder;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrlPattern;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
public class OAuth2AuthorizationEndpointIntegrationTest extends AbstractPostgresIntegrationTest {

    private static final String CLIENT_ID = "test-admin-bff";
    private static final String REDIRECT_URI = "http://localhost:12000/login/oauth2/code/admin-auth";

    private final MockMvc mockMvc;
    private final RegisteredClientRepository clientRepository;

    private String registeredClientId;

    @Autowired
    public OAuth2AuthorizationEndpointIntegrationTest(MockMvc mockMvc, RegisteredClientRepository clientRepository) {
        this.mockMvc = mockMvc;
        this.clientRepository = clientRepository;
    }

    @BeforeEach
    void registerClient() {
        RegisteredClient client = RegisteredClient
                .withId(UUID.randomUUID().toString())
                .clientId(CLIENT_ID)
                .clientSecret("{noop}test-client-secret")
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
                .build();

        clientRepository.save(client);
    }

    // 미인증 Authorization Request의 로그인 진입점 검증 테스트
    @Test
    void shouldRedirectUnauthenticatedAuthorizationRequestToLogin() throws Exception {

        mockMvc.perform(
                        get("/oauth2/authorize")
                                .accept(MediaType.TEXT_HTML)
                                .queryParam("response_type", "code")
                                .queryParam("client_id", CLIENT_ID)
                                .queryParam("redirect_uri", REDIRECT_URI)
                                .queryParam("scope", "admin.read")
                                .queryParam("state", "test-state-123")
                                .queryParam(
                                        "code_challenge",
                                        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
                                )
                                .queryParam("code_challenge_method", "S256")
                )
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrlPattern("**/login"))
                .andExpect(result -> {
                    String location = result.getResponse().getRedirectedUrl();

                    assertThat(location).isNotNull();
                    assertThat(location).doesNotContain("code=");
                    assertThat(location).doesNotContain("error=");
                });

    }

    // Authorization Code 발급 및 PKCE 검증 테스트
    @Test
    void shouldIssueAuthorizationCodeForAuthenticatedUser() throws Exception {
        String state = "test-state-123";
        String codeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        MvcResult result = mockMvc.perform(
                        get("/oauth2/authorize")
                                .with(user("test-admin").roles("ADMIN"))
                                .accept(MediaType.TEXT_HTML)
                                .queryParam("response_type", "code")
                                .queryParam("client_id", CLIENT_ID)
                                .queryParam("redirect_uri", REDIRECT_URI)
                                .queryParam("scope", "admin.read")
                                .queryParam("state", state)
                                .queryParam("code_challenge", codeChallenge)
                                .queryParam("code_challenge_method", "S256")
                )
                .andExpect(status().is3xxRedirection())
                .andReturn();

        String location = result.getResponse().getRedirectedUrl();

        assertThat(location).isNotNull();
        assertThat(location).startsWith(REDIRECT_URI + "?");

        MultiValueMap<String, String> queryParams = UriComponentsBuilder
                .fromUriString(location)
                .build()
                .getQueryParams();

        String authorizationCode = queryParams.getFirst("code");

        assertThat(authorizationCode).isNotBlank();
        assertThat(queryParams.getFirst("state")).isEqualTo(state);
        assertThat(queryParams.getFirst("error")).isNull();
    }

}

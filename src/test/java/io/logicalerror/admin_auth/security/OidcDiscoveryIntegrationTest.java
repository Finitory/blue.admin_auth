package io.logicalerror.admin_auth.security;

import io.logicalerror.admin_auth.support.AbstractPostgresIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
public class OidcDiscoveryIntegrationTest extends AbstractPostgresIntegrationTest {

    private final MockMvc mockMvc;

    @Autowired
    public OidcDiscoveryIntegrationTest(MockMvc mockMvc) {
        this.mockMvc = mockMvc;
    }

    // OIDC Discovery 통합 테스트
    @Test
    void shouldExposeOidcDiscoveryMetadata() throws Exception {
        mockMvc.perform(
                        get("/.well-known/openid-configuration")
                                .accept(MediaType.APPLICATION_JSON)
                )
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(
                        MediaType.APPLICATION_JSON
                ))
                .andExpect(jsonPath("$.issuer").value("http://localhost:12200"))
                .andExpect(jsonPath("$.authorization_endpoint").value("http://localhost:12200/oauth2/authorize"))
                .andExpect(jsonPath("$.token_endpoint").value("http://localhost:12200/oauth2/token"))
                .andExpect(jsonPath("$.jwks_uri").value("http://localhost:12200/oauth2/jwks"))
                .andExpect(jsonPath("$.userinfo_endpoint").value("http://localhost:12200/userinfo"))
                .andExpect(jsonPath("$.response_types_supported").isArray())
                .andExpect(jsonPath("$.grant_types_supported").isArray())
                .andExpect(jsonPath("$.id_token_signing_alg_values_supported").isArray());
    }

    @Test
    void shouldBlockUnusedOidcRegistrationEndpoint() throws Exception {
        mockMvc.perform(
                        get("/connect/register")
                )
                .andExpect(status().isForbidden());
    }

    @Test
    void shouldBlockUnusedOidcLogoutEndpoint() throws Exception {
        mockMvc.perform(
                        get("/connect/logout")
                )
                .andExpect(status().isForbidden());
    }

    @Test
    void shouldNotExposeUserInfoWithoutBearerToken() throws Exception {
        mockMvc.perform(
                get("/userinfo")
                        .accept(MediaType.APPLICATION_JSON)
        )
                .andExpect(result -> {
                    int status = result.getResponse().getStatus();
                    assertThat(status).isIn(401, 403);
                } );
    }
}

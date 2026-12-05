package io.logicalerror.admin_auth;

import io.logicalerror.admin_auth.security.signing.JwtSigningProperties;
import io.logicalerror.admin_auth.support.AbstractPostgresIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ApplicationTests extends AbstractPostgresIntegrationTest {

    private final MockMvc mockMvc;
    private final KeyPair jwtSigningKeyPair;
    private final JwtSigningProperties jwtSigningProperties;

    @Autowired
    public ApplicationTests(MockMvc mockMvc, KeyPair jwtSigningKeyPair, JwtSigningProperties jwtSigningProperties) {
        this.mockMvc = mockMvc;
        this.jwtSigningKeyPair = jwtSigningKeyPair;
        this.jwtSigningProperties = jwtSigningProperties;
    }

    @Test
    void contextLoads() {
    }

    @Test
    void healthIsPublic() throws Exception {
        mockMvc.perform(get("/health"))
                .andExpect(status().isOk());
    }

    @Test
    void protectedRequestRequiresAuthentication() throws Exception {
        mockMvc.perform(get("/"))
                .andExpect(status().is3xxRedirection());
    }

    @Test
    void authorizationServerEndpointAreNotAvailableYet() throws Exception {
        mockMvc.perform(get("/oauth2/authorize"))
                .andExpect(status().isForbidden());
    }

    @Test
    void devIdentityCanLogin() throws Exception {
        mockMvc.perform(
                        SecurityMockMvcRequestBuilders.formLogin()
                                .user("test-admin")
                                .password("test-password")
                )
                .andExpect(status().is3xxRedirection());
    }

    // KeyPair Bean 등록 테스트
    @Test
    void signingKeyPairIsLoadedFromTestConfiguration() {
        assertThat(jwtSigningKeyPair.getPrivate()).isNotNull();
        assertThat(jwtSigningKeyPair.getPublic()).isNotNull();

        RSAPublicKey publicKey = (RSAPublicKey) jwtSigningKeyPair.getPublic();
        assertThat(publicKey.getModulus().bitLength()).isGreaterThanOrEqualTo(3072);

        assertThat(jwtSigningProperties.keyId()).isEqualTo("admin-auth-test-key-01");
        assertThat(jwtSigningProperties.issuer()).isEqualTo("http://localhost:12200");
    }

    // JWKS Endpoint 공개 테스트
    @Test
    void jwksEndpointIsPublic() throws Exception {
        mockMvc.perform(get("/oauth2/jwks"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.keys").isArray())
                .andExpect(jsonPath("$.keys[0].kty").value("RSA"))
                .andExpect(jsonPath("$.keys[0].kid").value("admin-auth-test-key-01"))
                .andExpect(jsonPath("$.keys[0].alg").value("RS256"));
    }

}

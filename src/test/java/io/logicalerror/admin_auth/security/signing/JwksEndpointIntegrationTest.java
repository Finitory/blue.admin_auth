package io.logicalerror.admin_auth.security.signing;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import io.logicalerror.admin_auth.support.AbstractPostgresIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
public class JwksEndpointIntegrationTest extends AbstractPostgresIntegrationTest {

    private final MockMvc mockMvc;
    private final KeyPair jwtSigningKeyPair;
    private final JwtSigningProperties jwtSigningProperties;
    private final JWKSource<SecurityContext> jwkSource;

    @Autowired
    public JwksEndpointIntegrationTest(MockMvc mockMvc, KeyPair jwtSigningKeyPair, JwtSigningProperties jwtSigningProperties, JWKSource<SecurityContext> jwkSource) {
        this.mockMvc = mockMvc;
        this.jwtSigningKeyPair = jwtSigningKeyPair;
        this.jwtSigningProperties = jwtSigningProperties;
        this.jwkSource = jwkSource;
    }

    // JWKS 통합 테스트 구현
    @Test
    void shouldExposeMatchingPublicRsaKey() throws Exception {
        JWKSet jwkSet = fetchJwkSet();
        assertThat(jwkSet.getKeys()).hasSize(1);

        JWK jwk = jwkSet.getKeys().getFirst();
        assertThat(jwk).isInstanceOf(RSAKey.class);

        RSAKey rsaJwk = (RSAKey) jwk;
        assertThat(rsaJwk.getKeyID()).isEqualTo(jwtSigningProperties.keyId());
        assertThat(rsaJwk.getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
        assertThat(rsaJwk.getKeyUse()).isEqualTo(KeyUse.SIGNATURE);

        RSAPublicKey expected = (RSAPublicKey) jwtSigningKeyPair.getPublic();
        RSAPublicKey actual = rsaJwk.toRSAPublicKey();
        assertThat(actual.getModulus()).isEqualTo(expected.getModulus());
        assertThat(actual.getPublicExponent()).isEqualTo(expected.getPublicExponent());
    }

    @Test
    void shouldNeverExposePrivateKeyParameters() throws Exception {
        JWKSet jwkSet = fetchJwkSet();
        assertThat(jwkSet.getKeys()).isNotEmpty();

        Set<String> privateParameters = Set.of(
                "d", "p", "q", "dp", "dq", "qi", "oth"
        );

        for (JWK jwk : jwkSet.getKeys()) {
            assertThat(jwk.isPrivate()).isFalse();
            assertThat(jwk.toJSONObject().keySet()).doesNotContainAnyElementsOf(privateParameters);
        }
    }

    // Token Endpoint의 POST 검증
    @Test
    void shouldRejectInvalidClientAuthentication() throws Exception {
        mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic("unknown-client", "invalid-secret"))
                                .param("grant_type", "client_credentials")
                )
                .andExpect(status().isUnauthorized())
                .andExpect(result ->
                        assertThat(result.getResponse().getContentAsString()).doesNotContain("access_token")
                );
    }

    // JWKS 기반 JWT 검증 및 RSA 키 영속성 테스트
    @Test
    void shouldVerifyJwtUsingPublicKeyFromHttpJwks() throws Exception {
        String token = createSignedJwt();

        JWKSet jwkSet = fetchJwkSet();

        String keyId = com.nimbusds.jwt.SignedJWT
                .parse(token)
                .getHeader()
                .getKeyID();

        assertThat(keyId).isEqualTo(jwtSigningProperties.keyId());

        JWK selectedKey = jwkSet.getKeyByKeyId(keyId);
        assertThat(selectedKey).isInstanceOf(RSAKey.class);
        assertThat(selectedKey.isPrivate()).isFalse();

        RSAKey publicJwk = (RSAKey) selectedKey;

        NimbusJwtDecoder decoder = createPublicKeyDecoder(
                publicJwk.toRSAPublicKey()
        );

        Jwt verified = decoder.decode(token);
        assertThat(verified.getSubject()).isEqualTo("test-subject-001");
        assertThat(verified.getIssuer().toString()).isEqualTo(jwtSigningProperties.issuer());
        assertThat(verified.getAudience()).containsExactly("admin-api");
        assertThat(verified.getHeaders()).containsEntry("kid", keyId);
    }

    // RSA 키 재로딩 후 기존 JWT 검증 테스트
    @Test
    void shouldVerifyExistingJwtAfterReloadingPersistedKeys() throws Exception {
        String exisingToken = createSignedJwt();

        KeyPair reloadedKeyPair = RsaKeyLoader.load(
                jwtSigningProperties.privateKeyPath(),
                jwtSigningProperties.publicKeyPath()
        );

        RSAPublicKey reloaderPublicKey = (RSAPublicKey) reloadedKeyPair.getPublic();

        NimbusJwtDecoder decoder = createPublicKeyDecoder(reloaderPublicKey);

        Jwt verified = decoder.decode(exisingToken);

        assertThat(verified.getSubject()).isEqualTo("test-subject-001");
        assertThat(verified.getIssuer().toString()).isEqualTo(jwtSigningProperties.issuer());
    }


    private JWKSet fetchJwkSet() throws Exception {
        String body = mockMvc.perform(get("/oauth2/jwks"))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString();

        return JWKSet.parse(body);
    }

    private String createSignedJwt() {
        NimbusJwtEncoder encoder = new NimbusJwtEncoder(jwkSource);
        Instant now = Instant.now();

        JwtClaimsSet claimsSet = JwtClaimsSet.builder()
                .issuer(jwtSigningProperties.issuer())
                .subject("test-subject-001")
                .audience(List.of("admin-api"))
                .issuedAt(now)
                .notBefore(now.minusSeconds(5))
                .expiresAt(now.plusSeconds(300))
                .id(UUID.randomUUID().toString())
                .build();

        JwsHeader header = JwsHeader
                .with(SignatureAlgorithm.RS256)
                .keyId(jwtSigningProperties.keyId())
                .build();

        return encoder.encode(
                JwtEncoderParameters.from(header, claimsSet)
        ).getTokenValue();
    }

    private NimbusJwtDecoder createPublicKeyDecoder(RSAPublicKey publicKey) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder
                .withPublicKey(publicKey)
                .signatureAlgorithm(SignatureAlgorithm.RS256)
                .build();

        decoder.setJwtValidator(
                JwtValidators.createDefaultWithIssuer(
                        jwtSigningProperties.issuer()
                )
        );

        return decoder;
    }

}

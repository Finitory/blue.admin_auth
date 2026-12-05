package io.logicalerror.admin_auth.security.signing;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

public class JwtSigningIntegrationTest {
    private static final String KEY_ID = "admin-auth-test-key-01";
    private static final String ISSUER = "http://localhost:12200";

    @TempDir
    Path tempDir;

    private final ApplicationContextRunner contextRunner =
            new ApplicationContextRunner().withUserConfiguration(JwtSigningConfig.class);

    // JWT Signing & Issuer 검증
    @Test
    void shouldSignAndVerifyJwtWithRsaKeyPair() throws Exception {
        KeyPair keyPair = generateKeyPair();

        Path privateKey = writePem(
                "private.pem",
                "PRIVATE KEY",
                keyPair.getPrivate().getEncoded()
        );

        Path publicKey = writePem(
                "publie.pem",
                "PUBLIC KEY",
                keyPair.getPublic().getEncoded()

        );

        contextRunner.withPropertyValues(
                "blue.auth.signing.private-key-path=" + privateKey,
                "blue.auth.signing.public-key-path=" + publicKey,
                "blue.auth.signing.key-id=" + KEY_ID,
                "blue.auth.signing.issuer=" + ISSUER
        ).run(context -> {
            assertThat(context).hasNotFailed();

            @SuppressWarnings("unchecked")
            JWKSource<SecurityContext> jwkSource = context.getBean("jwkSource", JWKSource.class);

            NimbusJwtEncoder encoder = new NimbusJwtEncoder(jwkSource);

            Instant now = Instant.now();

            JwtClaimsSet claimsSet = JwtClaimsSet.builder()
                    .issuer(ISSUER)
                    .subject("test-subject-001")
                    .audience(List.of("admin-api"))
                    .issuedAt(now)
                    .notBefore(now.minusSeconds(5))
                    .expiresAt(now.plusSeconds(300))
                    .id(UUID.randomUUID().toString())
                    .build();

            JwsHeader jwsHeader = JwsHeader
                    .with(SignatureAlgorithm.RS256)
                    .keyId(KEY_ID)
                    .build();

            Jwt signedJwt = encoder.encode(JwtEncoderParameters.from(jwsHeader, claimsSet));

            assertThat(signedJwt.getTokenValue()).isNotBlank();
            assertThat(signedJwt.getTokenValue().split("\\.")).hasSize(3);
            assertThat(signedJwt.getHeaders())
                    .containsEntry("alg", SignatureAlgorithm.RS256)
                    .containsEntry("kid", KEY_ID);

            RSAPublicKey publicKeyObject = (RSAPublicKey) keyPair.getPublic();

            NimbusJwtDecoder decoder = NimbusJwtDecoder
                    .withPublicKey(publicKeyObject)
                    .signatureAlgorithm(SignatureAlgorithm.RS256)
                    .build();

            decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(ISSUER));

            Jwt verifiedJwt = decoder.decode(signedJwt.getTokenValue());

            assertThat(verifiedJwt.getSubject()).isEqualTo("test-subject-001");
            assertThat(verifiedJwt.getIssuer().toString()).isEqualTo(ISSUER);
            assertThat(verifiedJwt.getAudience()).containsExactly("admin-api");
            assertThat(verifiedJwt.getExpiresAt()).isAfter(Instant.now());
            assertThat(verifiedJwt.getId()).isNotBlank();
            assertThat(verifiedJwt.getHeaders()).containsEntry("kid", KEY_ID);
        });


    }

    // JWT 검증 실패 테스트
    @Test
    void shouldRejectTamperedJwtPayload() throws Exception {
        KeyPair keyPair = generateKeyPair();
        Instant now = Instant.now();

        String token = createSignedJwt(
                keyPair,
                ISSUER,
                now,
                now,
                now.plusSeconds(300),
                JWSAlgorithm.RS256
        );

        String[] parts = token.split("\\.", -1);

        String payload = new String(
                Base64.getUrlDecoder().decode(parts[1]),
                StandardCharsets.UTF_8
        );

        assertThat(payload).contains("test-subject-001");

        String tamperedPayload = payload.replace(
                "test-subject-001",
                "attacker-001"
        );

        parts[1] = Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(
                        tamperedPayload.getBytes(StandardCharsets.UTF_8)
                );

        String tamperedToken = String.join(".", parts);

        NimbusJwtDecoder decoder = createDecoder(keyPair);

        assertThatThrownBy(() -> decoder.decode(tamperedToken))
                .isInstanceOf(JwtException.class);
    }

    @Test
    void shouldRejectJwtVerifiedWithDifferentKey() throws Exception {
        KeyPair signingKey = generateKeyPair();
        KeyPair otherKey = generateKeyPair();

        Instant now = Instant.now();

        String token = createSignedJwt(
                signingKey,
                ISSUER,
                now,
                now,
                now.plusSeconds(300),
                JWSAlgorithm.RS256
        );

        NimbusJwtDecoder decoder = createDecoder(otherKey);

        assertThatThrownBy(() -> decoder.decode(token))
                .isInstanceOf(JwtException.class);
    }

    @Test
    void shouldRejectExpiredJwt() throws Exception {
        KeyPair keyPair = generateKeyPair();
        Instant now = Instant.now();

        String token = createSignedJwt(
                keyPair,
                ISSUER,
                now.minusSeconds(1200),
                now.minusSeconds(1200),
                now.minusSeconds(600),
                JWSAlgorithm.RS256
        );

        NimbusJwtDecoder decoder = createDecoder(keyPair);

        assertThatThrownBy(() -> decoder.decode(token))
                .isInstanceOf(JwtValidationException.class);
    }

    @Test
    void shouldRejectJwtWithDifferentIssuer() throws Exception {
        KeyPair keyPair = generateKeyPair();
        Instant now = Instant.now();

        String token = createSignedJwt(
                keyPair,
                "https://unknown-issuer.example",
                now,
                now,
                now.plusSeconds(300),
                JWSAlgorithm.RS256
        );

        NimbusJwtDecoder decoder = createDecoder(keyPair);

        assertThatThrownBy(() -> decoder.decode(token))
                .isInstanceOf(JwtValidationException.class);
    }

    @Test
    void shouldRejectJwtBeforeNotBeforeTime() throws Exception {
        KeyPair keyPair = generateKeyPair();
        Instant now = Instant.now();

        String token = createSignedJwt(
                keyPair,
                ISSUER,
                now,
                now.plusSeconds(600),
                now.plusSeconds(1200),
                JWSAlgorithm.RS256
        );

        NimbusJwtDecoder decoder = createDecoder(keyPair);

        assertThatThrownBy(() -> decoder.decode(token))
                .isInstanceOf(JwtValidationException.class);
    }

    @Test
    void shouldRejectJwtWithUnsupportedAlgorithm() throws Exception {
        KeyPair keyPair = generateKeyPair();
        Instant now = Instant.now();

        String token = createSignedJwt(
                keyPair,
                ISSUER,
                now,
                now,
                now.plusSeconds(300),
                JWSAlgorithm.PS256
        );

        NimbusJwtDecoder decoder = createDecoder(keyPair);

        assertThatThrownBy(() -> decoder.decode(token))
                .isInstanceOf(JwtException.class);
    }




    private KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);

        return generator.generateKeyPair();
    }

    private Path writePem(String filename, String type, byte[] encoded) throws Exception {
        Path path = tempDir.resolve(filename);

        String base64 = Base64.getMimeEncoder(
                64,
                new byte[]{'\n'}
        ).encodeToString(encoded);

        String pem = "-----BEGIN " + type + "-----\n"
                + base64
                + "\n-----END " + type + "-----\n";

        Files.writeString(path, pem, StandardCharsets.US_ASCII);

        return path;
    }

    private String createSignedJwt(
            KeyPair signingKey,
            String issuer,
            Instant issuedAt,
            Instant notBefore,
            Instant expiresAt,
            JWSAlgorithm algorithm
    ) throws Exception {
        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                .issuer(issuer)
                .subject("test-subject-001")
                .audience("admin-api")
                .issueTime(Date.from(issuedAt))
                .notBeforeTime(Date.from(notBefore))
                .expirationTime(Date.from(expiresAt))
                .build();

        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(algorithm).keyID(KEY_ID).build(),
                claimsSet
        );

        jwt.sign(new RSASSASigner(
                (RSAPrivateKey) signingKey.getPrivate()
        ));

        return jwt.serialize();
    }

    private NimbusJwtDecoder createDecoder(KeyPair verificationKey) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder
                .withPublicKey(
                        (RSAPublicKey) verificationKey.getPublic()
                )
                .signatureAlgorithm(SignatureAlgorithm.RS256)
                .build();

        decoder.setJwtValidator(
                JwtValidators.createDefaultWithIssuer(ISSUER)
        );

        return decoder;
    }

}

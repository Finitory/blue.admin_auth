package io.logicalerror.admin_auth.security.signing;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

public class JwtSigningConfigTest {

    @TempDir
    Path tempDir;

    private final ApplicationContextRunner contextRunner =
            new ApplicationContextRunner().withUserConfiguration(JwtSigningConfig.class);

    private ApplicationContextRunner withKeySettings(Path privateKey, Path publicKey) {
        return contextRunner.withPropertyValues(
                "blue.auth.signing.private-key-path=" + privateKey,
                "blue.auth.signing.public-key-path=" + publicKey,
                "blue.auth.signing.key-id=test-key-01",
                "blue.auth.signing.issuer=http://localhost:12200"
        );
    }

    private KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        return generator.generateKeyPair();
    }

    private Path writePem(String filename, String type, byte[] encoded) throws Exception {
        Path path = tempDir.resolve(filename);

        String base64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(encoded);

        Files.writeString(
                path,
                "-----BEGIN " + type + "-----\n"
                        + base64
                        + "\n-----END " + type + "-----\n",
                StandardCharsets.US_ASCII
        );

        return path;
    }

    // Spring Context 수준에서 Fail-Close 검증

    @Test
    void shouldRejectMissingSigningConfiguration() {
        contextRunner.run(context ->
                assertThat(context.getStartupFailure()).isNotNull()
        );
    }

    @Test
    void shouldRejectMissingKeyFiles() {
        Path privateKey = tempDir.resolve("missing-private.pem");
        Path publicKey = tempDir.resolve("missing-public.pem");

        withKeySettings(privateKey, publicKey)
                .run(context ->
                        assertThat(context.getStartupFailure()).isNotNull()
                );
    }

    @Test
    void shouldRejectMalformedPrivateKey() throws Exception {
        Path privateKey = tempDir.resolve("invalid-private.pem");
        Files.writeString(privateKey, "invalid");

        KeyPair valid = generateKeyPair();
        Path publicKey = writePem(
                "public.pem",
                "PUBLIC KEY",
                valid.getPublic().getEncoded());

        withKeySettings(privateKey, publicKey)
                .run(context ->
                        assertThat(context.getStartupFailure()).isNotNull()
                );
    }

    @Test
    void shouldRejectMismatchedKeyPair() throws Exception {
        KeyPair first = generateKeyPair();
        KeyPair second = generateKeyPair();

        Path privateKey = writePem(
                "private.pem",
                "PRIVATE KEY",
                first.getPrivate().getEncoded()
        );

        Path publicKey = writePem(
                "public.pem",
                "PUBLIC KEY",
                second.getPublic().getEncoded()
        );

        withKeySettings(privateKey, publicKey)
                .run(context ->
                        assertThat(context.getStartupFailure()).isNotNull());
    }

    @Test
    void shouldCreateKeyPairBeanWithValidKeys() throws Exception {
        KeyPair original = generateKeyPair();

        Path privateKey = writePem(
                "private.pem",
                "PRIVATE KEY",
                original.getPrivate().getEncoded()
        );

        Path publicKey = writePem(
                "public.pem",
                "PUBLIC KEY",
                original.getPublic().getEncoded()
        );

        withKeySettings(privateKey, publicKey)
                .run(context -> {
                    assertThat(context.getStartupFailure()).isNull();
                    assertThat(context).hasSingleBean(KeyPair.class);

                    KeyPair loaded = context.getBean(KeyPair.class);
                    assertThat(loaded.getPublic().getEncoded())
                            .containsExactly(original.getPublic().getEncoded());
                });

    }


    // JWKSource Bean 및 키 정보 검증
    @Test
    void shouldProvideRsaSigningJwk() throws Exception {
        KeyPair original = generateKeyPair();

        Path privateKey = writePem(
                "private.pem",
                "PRIVATE KEY",
                original.getPrivate().getEncoded()
        );

        Path publicKey = writePem(
                "public.pem",
                "PUBLIC KEY",
                original.getPublic().getEncoded()
        );

        withKeySettings(privateKey, publicKey)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasSingleBean(JWKSource.class);

                    JWKSource<SecurityContext> jwkSource = context.getBean("jwkSource", JWKSource.class);

                    JWKSelector jwkSelector = new JWKSelector(
                            new JWKMatcher.Builder()
                                    .keyID("test-key-01")
                                    .build()
                    );

                    List<JWK> jwkList = jwkSource.get(jwkSelector, null);
                    assertThat(jwkList).hasSize(1);
                    assertThat(jwkList.getFirst()).isInstanceOf(RSAKey.class);

                    RSAKey rsaKey = (RSAKey) jwkList.getFirst();
                    assertThat(rsaKey.getKeyID()).isEqualTo("test-key-01");
                    assertThat(rsaKey.getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
                    assertThat(rsaKey.getKeyUse()).isEqualTo(KeyUse.SIGNATURE);
                    assertThat(rsaKey.isPrivate()).isTrue();

                    RSAPublicKey originalPublicKey = (RSAPublicKey) original.getPublic();
                    assertThat(rsaKey.toRSAPublicKey().getModulus())
                            .isEqualTo(originalPublicKey.getModulus());
                    assertThat(rsaKey.toRSAPublicKey().getPublicExponent())
                            .isEqualTo(originalPublicKey.getPublicExponent());
                    assertThat(rsaKey.toPublicJWK().isPrivate()).isFalse();
                });
    }

    @Test
    void shouldReturnNoJwkForUnknownKeyId() throws Exception {
        KeyPair original = generateKeyPair();

        Path privateKey = writePem(
                "private.pem",
                "PRIVATE KEY",
                original.getPrivate().getEncoded()
        );

        Path publicKey = writePem(
                "public.pem",
                "PUBLIC KEY",
                original.getPublic().getEncoded()
        );

        withKeySettings(privateKey, publicKey)
                .run(context -> {
                    assertThat(context).hasNotFailed();

                    JWKSource<SecurityContext> jwkSource = context.getBean("jwkSource", JWKSource.class);
                    JWKSelector jwkSelector = new JWKSelector(
                            new JWKMatcher.Builder()
                                    .keyID("unKnown-key")
                                    .build()
                    );

                    List<JWK> jwkList = jwkSource.get(jwkSelector, null);
                    assertThat(jwkList).isEmpty();
                });
    }

}

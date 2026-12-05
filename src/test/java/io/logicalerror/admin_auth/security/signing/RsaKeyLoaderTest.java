package io.logicalerror.admin_auth.security.signing;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Transactional
public class RsaKeyLoaderTest {

    @TempDir
    Path tempDir;

    private KeyPair generateKeyPair(int bits) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(bits);
        return generator.generateKeyPair();
    }

    private void writePem(Path path, String type, byte[] encoded) throws Exception {
        String base64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(encoded);

        String pem = "-----BEGIN " + type + "-----\n"
                + base64
                + "\n-----END " + type + "-----\n";

        Files.writeString(path, pem, StandardCharsets.US_ASCII);
    }

    private Path writePrivateKey(KeyPair keyPair) throws Exception {
        Path path = tempDir.resolve("private.pem");
        writePem(path, "PRIVATE KEY", keyPair.getPrivate().getEncoded());
        return path;
    }

    private Path writePublicKey(KeyPair keyPair) throws Exception {
        Path path = tempDir.resolve("publice.pem");
        writePem(path, "PUBLIC KEY", keyPair.getPublic().getEncoded());
        return path;
    }

    @Test
    void shouldLoadValidRsaKeyPair() throws Exception {
        KeyPair original = generateKeyPair(3072);

        Path privateKey = writePrivateKey(original);
        Path publicKey = writePublicKey(original);

        KeyPair loaded = RsaKeyLoader.load(privateKey, publicKey);

        assertThat(loaded.getPrivate().getEncoded())
                .containsExactly(original.getPrivate().getEncoded());
        assertThat(loaded.getPublic().getEncoded())
                .containsExactly(original.getPublic().getEncoded());
    }

    @Test
    void shouldRejectMissingKeyFiles() {
        Path privateKey = tempDir.resolve("missing-private.pem");
        Path publicKey = tempDir.resolve("missing-public.pem");

        assertThatThrownBy(() -> RsaKeyLoader.load(privateKey, publicKey))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void shouldRejectMismatchedKeyPair() throws Exception {
        KeyPair first = generateKeyPair(3072);
        KeyPair second = generateKeyPair(3072);

        Path privateKey = writePrivateKey(first);
        Path publicKey = writePublicKey(second);

        assertThatThrownBy(() ->
                RsaKeyLoader.load(privateKey, publicKey)
        )
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Failed to load RSA");
    }

    @Test
    void shouldRejectRsaKeySmallerThan3072Bits() throws Exception {
        KeyPair original = generateKeyPair(2048);

        Path privateKey = writePrivateKey(original);
        Path publicKey = writePublicKey(original);

        assertThatThrownBy(() ->
                RsaKeyLoader.load(privateKey, publicKey)
        )
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void shouldPreserveKeyIdentityAfterReload() throws Exception {
        KeyPair original = generateKeyPair(3072);

        Path privateKey = writePrivateKey(original);
        Path publicKey = writePublicKey(original);

        KeyPair first = RsaKeyLoader.load(privateKey, publicKey);
        KeyPair second = RsaKeyLoader.load(privateKey, publicKey);

        assertThat(first.getPrivate().getEncoded())
                .containsExactly(second.getPrivate().getEncoded());

        RSAPublicKey firstPublic = (RSAPublicKey) first.getPublic();
        RSAPublicKey secondPublic = (RSAPublicKey) second.getPublic();

        assertThat(firstPublic.getModulus())
                .isEqualTo(secondPublic.getModulus());

        assertThat(firstPublic.getPublicExponent())
                .isEqualTo(secondPublic.getPublicExponent());
    }
}

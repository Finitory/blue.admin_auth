package io.logicalerror.admin_auth.support;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;

public class RsaTestKeyGenerator {
    private static final Path PRIVATE_KEY_PATH;
    private static final Path PUBLIC_KEY_PATH;

    private RsaTestKeyGenerator() {
    }

    static {
        try {
            Path directory = Files.createTempDirectory("admin-auth-test-signing-");

            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(3072);

            KeyPair keyPair = generator.generateKeyPair();

            PRIVATE_KEY_PATH = directory.resolve("private.pem");
            PUBLIC_KEY_PATH = directory.resolve("public.pem");

            writePem(PRIVATE_KEY_PATH, "PRIVATE KEY", keyPair.getPrivate().getEncoded());
            writePem(PUBLIC_KEY_PATH, "PUBLIC KEY", keyPair.getPublic().getEncoded());

            PRIVATE_KEY_PATH.toFile().deleteOnExit();
            PUBLIC_KEY_PATH.toFile().deleteOnExit();
            directory.toFile().deleteOnExit();
        } catch (Exception exception) {
            throw new ExceptionInInitializerError(exception);
        }
    }

    public static Path privateKeyPath() {
        return PRIVATE_KEY_PATH;
    }

    public static Path publicKeyPath() {
        return PUBLIC_KEY_PATH;
    }

    private static void writePem(Path path, String type, byte[] encoded) throws Exception {
        String base64 = Base64.getMimeEncoder(64, new byte[]{'\n'})
                .encodeToString(encoded);

        String pem = "-----BEGIN " + type + "-----\n"
                + base64
                + "\n-----END " + type + "-----\n";

        Files.writeString(path, pem, StandardCharsets.US_ASCII);
    }
}

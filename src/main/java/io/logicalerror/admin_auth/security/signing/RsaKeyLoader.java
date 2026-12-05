package io.logicalerror.admin_auth.security.signing;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

public class RsaKeyLoader {

    private RsaKeyLoader() {
    }

    public static KeyPair load(Path privateKeyPath, Path publicKeyPath) {
        try {
            KeyFactory keyFactory = KeyFactory.getInstance("RSA");
            byte[] privateKeyBytes = readPem(privateKeyPath, "PRIVATE KEY");
            byte[] publicKeyBytes = readPem(publicKeyPath, "PUBLIC KEY");

            PrivateKey privateKey = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(privateKeyBytes));
            PublicKey publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(publicKeyBytes));

            if (!(privateKey instanceof RSAPrivateCrtKey rsaPrivate)
                    || !(publicKey instanceof RSAPublicKey rsaPublic)) {
                throw new IllegalStateException("RSA key format is not supported");
            }

            if (!rsaPrivate.getModulus().equals(rsaPublic.getModulus())
                    || !rsaPrivate.getPublicExponent().equals(rsaPublic.getPublicExponent())) {
                throw new IllegalStateException("RSA private and public keys do not match");
            }

            if (rsaPublic.getModulus().bitLength() < 3072) {
                throw new IllegalStateException("RSA key size must be at leat 3072 bits");
            }

            return new KeyPair(rsaPublic, rsaPrivate);

        } catch (Exception exception) {
            throw new IllegalStateException(
                    "Failed to load RSA signing key pair",
                    exception
            );
        }
    }

    private static byte[] readPem(Path path, String type) throws IOException {
        String pem = Files.readString(path, StandardCharsets.US_ASCII).trim();
        String header = "-----BEGIN " + type + "-----";
        String footer = "-----END " + type + "-----";

        if (!pem.startsWith(header) || !pem.endsWith(footer)) {
            throw new IllegalArgumentException("Unexpected PEM format");
        }

        String base64 = pem
                .substring(
                        header.length(),
                        pem.length() - footer.length()
                )
                .replaceAll("\\s", "");

        return Base64.getDecoder().decode(base64);
    }

}

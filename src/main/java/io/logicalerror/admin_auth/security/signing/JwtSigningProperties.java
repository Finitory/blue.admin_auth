package io.logicalerror.admin_auth.security.signing;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.nio.file.Path;

@ConfigurationProperties(prefix = "blue.auth.signing")
public record JwtSigningProperties(
        Path privateKeyPath,
        Path publicKeyPath,
        String keyId,
        String issuer
) {
}

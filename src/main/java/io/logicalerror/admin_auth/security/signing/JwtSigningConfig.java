package io.logicalerror.admin_auth.security.signing;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;

import java.security.KeyPair;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(JwtSigningProperties.class)
public class JwtSigningConfig {

    @Bean
    public KeyPair jwtSigningKeyPair(JwtSigningProperties properties) {
        validate(properties);

        return RsaKeyLoader.load(properties.privateKeyPath(), properties.publicKeyPath());
    }

    @Bean
    public JWKSource<SecurityContext> jwkSource(KeyPair jwtSigningKeyPair, JwtSigningProperties properties) {
        RSAPublicKey publicKey = (RSAPublicKey) jwtSigningKeyPair.getPublic();
        RSAPrivateKey privateKey = (RSAPrivateKey) jwtSigningKeyPair.getPrivate();

        RSAKey rsaKey = new RSAKey.Builder(publicKey)
                .privateKey(privateKey)
                .keyID(properties.keyId())
                .keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.RS256)
                .build();

        JWKSet jwkSet = new JWKSet(rsaKey);

        return new ImmutableJWKSet<>(jwkSet);
    }

    @Bean
    public AuthorizationServerSettings authorizationServerSettings(JwtSigningProperties jwtSigningProperties) {
        return AuthorizationServerSettings.builder()
                .issuer(jwtSigningProperties.issuer())
                .build();
    }

    @Bean
    public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
        return OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
    }

    private void validate(JwtSigningProperties properties) {
        if (properties.privateKeyPath() == null
                || properties.publicKeyPath() == null) {
            throw new IllegalStateException("JWT signing key paths are required");
        }

        if (properties.keyId() == null
                || properties.keyId().isBlank()) {
            throw new IllegalStateException("JST signing key ID is required");
        }

        if (properties.issuer() == null
                || properties.issuer().isBlank()) {
            throw new IllegalStateException("JWT issuer is required");
        }
    }
}

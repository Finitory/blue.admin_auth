package io.logicalerror.admin_auth.security.client;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Profile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.UUID;

@Component
@Profile("dev")
@EnableConfigurationProperties(DevClientProperties.class)
public class DevRegisteredClientInitializer implements ApplicationRunner {

    private static final String BFF_CLIENT_ID = "admin-bff";
    private static final String SERVICE_CLIENT_ID = "admin-service-dev";

    private final RegisteredClientRepository clients;
    private final PasswordEncoder passwordEncoder;
    private final DevClientProperties clientProperties;

    @Autowired
    public DevRegisteredClientInitializer(RegisteredClientRepository clients, PasswordEncoder passwordEncoder, DevClientProperties clientProperties) {
        this.clients = clients;
        this.passwordEncoder = passwordEncoder;
        this.clientProperties = clientProperties;
    }

    @Override
    public void run(ApplicationArguments args) throws Exception {
        registerIfAbsent(createBffClient());
        registerIfAbsent(createServiceClient());
    }

    private void registerIfAbsent(RegisteredClient candidate) {
        if (clients.findByClientId(candidate.getClientId()) != null) {
            return;
        }

        clients.save(candidate);
    }

    private RegisteredClient createBffClient() {
        return RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(BFF_CLIENT_ID)
                .clientName("Admin BFF")
                .clientSecret(passwordEncoder.encode(clientProperties.bffSecret()))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUri(clientProperties.bffRedirectUri())
                .scope(OidcScopes.OPENID)
                .scope(OidcScopes.PROFILE)
                .scope("admin.read")
                .scope("admin.write")
                .clientSettings(ClientSettings.builder()
                        .requireProofKey(true)
                        .requireAuthorizationConsent(false)
                        .build())
                .tokenSettings(TokenSettings.builder()
                        .authorizationCodeTimeToLive(Duration.ofMinutes(5))
                        .accessTokenTimeToLive(Duration.ofMinutes(10))
                        .refreshTokenTimeToLive(Duration.ofDays(7))
                        .reuseRefreshTokens(true)
                        .build())
                .build();
    }

    private RegisteredClient createServiceClient() {
        return RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(SERVICE_CLIENT_ID)
                .clientName("Development Service Client")
                .clientSecret(passwordEncoder.encode(clientProperties.serviceSecret()))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .scope("service.read")
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(Duration.ofMinutes(10))
                        .build())
                .build();
    }
}

package io.logicalerror.admin_auth.security.client;

import io.logicalerror.admin_auth.support.AbstractPostgresIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
public class DevOidcClientScopeUpgradeIntegrationTest extends AbstractPostgresIntegrationTest {

    private static final String CLIENT_ID = "admin-bff";
    private static final String REDIRECT_URI = "http://localhost:12000/login/oauth2/code/admin-auth";

    private final RegisteredClientRepository clientRepository;
    private final PasswordEncoder passwordEncoder;

    @Autowired
    public DevOidcClientScopeUpgradeIntegrationTest(RegisteredClientRepository clientRepository, PasswordEncoder passwordEncoder) {
        this.clientRepository = clientRepository;
        this.passwordEncoder = passwordEncoder;
    }

    // 기존 JDBC Client에 OIDC Scope 적용 테스트
    @Test
    void shouldUpgradeOnlyOidcScopesAndPreserveExistingSettings() {
        String id = UUID.randomUUID().toString();
        String secretHash = passwordEncoder.encode("test-bff-secret");

        RegisteredClient original = RegisteredClient
                .withId(id)
                .clientId(CLIENT_ID)
                .clientSecret(secretHash)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUri(REDIRECT_URI)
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

        clientRepository.save(original);

        DevOidcClientScopeUpgrade upgrade = new DevOidcClientScopeUpgrade(clientRepository);
        assertThat(upgrade.upgrade()).isTrue();

        RegisteredClient updated = clientRepository.findByClientId(CLIENT_ID);
        assertThat(updated).isNotNull();
        assertThat(updated.getScopes())
                .containsExactlyInAnyOrder(
                        "admin.read",
                        "admin.write",
                        OidcScopes.OPENID,
                        OidcScopes.PROFILE
                );
        assertThat(updated.getId()).isEqualTo(original.getId());
        assertThat(updated.getClientId()).isEqualTo(original.getClientId());
        assertThat(updated.getClientSecret()).isEqualTo(original.getClientSecret());
        assertThat(updated.getClientAuthenticationMethods()).isEqualTo(original.getClientAuthenticationMethods());
        assertThat(updated.getAuthorizationGrantTypes()).isEqualTo(original.getAuthorizationGrantTypes());
        assertThat(updated.getRedirectUris()).isEqualTo(original.getRedirectUris());
        assertThat(updated.getClientSettings()).isEqualTo(original.getClientSettings());
        assertThat(updated.getTokenSettings()).isEqualTo(original.getTokenSettings());

        assertThat(upgrade.upgrade()).isFalse();  // 멱등성 테스트

        RegisteredClient reloaded = clientRepository.findByClientId(CLIENT_ID);

        assertThat(reloaded).isNotNull();
        assertThat(reloaded.getId()).isEqualTo(id);
        assertThat(reloaded.getClientSecret()).isEqualTo(secretHash);
        assertThat(reloaded.getScopes()).isEqualTo(updated.getScopes());
    }

    @Test
    void shouldFailWhenTargetClientDoesNotExist() {
        DevOidcClientScopeUpgrade upgrade = new DevOidcClientScopeUpgrade(clientRepository);

        assertThatThrownBy(upgrade::upgrade)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("admin-bff");
    }
}

package io.logicalerror.admin_auth.security.client;

import io.logicalerror.admin_auth.support.AbstractPostgresIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
public class DevRegisteredClientIntegrationTest extends AbstractPostgresIntegrationTest {
    private static final String BFF_ID = "admin-bff";
    private static final String BFF_SECRET = "integration-bff-secret";

    private static final String SERVICE_ID = "admin-service-dev";
    private static final String SERVICE_SECRET = "integration-service-secret";

    private static final String REDIRECT_URI = "http://localhost:12000/login/oauth2/code/admin-auth";

    private final RegisteredClientRepository repository;
    private final PasswordEncoder passwordEncoder;
    private final JdbcTemplate jdbcTemplate;

    @Autowired
    public DevRegisteredClientIntegrationTest(RegisteredClientRepository repository, PasswordEncoder passwordEncoder, JdbcTemplate jdbcTemplate) {
        this.repository = repository;
        this.passwordEncoder = passwordEncoder;
        this.jdbcTemplate = jdbcTemplate;
    }

    private DevRegisteredClientInitializer createInitializer() {
        DevClientProperties clientProperties = new DevClientProperties(BFF_SECRET, SERVICE_SECRET, REDIRECT_URI);

        return new DevRegisteredClientInitializer(repository, passwordEncoder, clientProperties);
    }

    private void initializeClients() throws Exception {
        createInitializer().run(new DefaultApplicationArguments(new String[0]));
    }

    private RegisteredClient getClient(String clientId) {
        RegisteredClient client = repository.findByClientId(clientId);
        assertThat(client).isNotNull();
        return client;
    }

    // JDBC Registered Client 통합 테스트
    @Test
    void shouldPersistClientsWithExpectedConfiguration() throws Exception {
        initializeClients();

        RegisteredClient bff = getClient(BFF_ID);
        RegisteredClient service = getClient(SERVICE_ID);

        // Bff
        assertThat(bff.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
        assertThat(bff.getAuthorizationGrantTypes()).containsExactlyInAnyOrder(
                AuthorizationGrantType.AUTHORIZATION_CODE,
                AuthorizationGrantType.REFRESH_TOKEN
        );
        assertThat(bff.getRedirectUris()).containsExactly(REDIRECT_URI);
        assertThat(bff.getScopes())
                .containsExactlyInAnyOrder(
                        OidcScopes.OPENID,
                        OidcScopes.PROFILE,
                        "admin.read",
                        "admin.write"
                );
        assertThat(bff.getClientSettings().isRequireProofKey()).isTrue();
        assertThat(bff.getClientSettings().isRequireAuthorizationConsent()).isFalse();

        assertThat(bff.getTokenSettings().getAuthorizationCodeTimeToLive()).isEqualTo(Duration.ofMinutes(5));
        assertThat(bff.getTokenSettings().getAccessTokenTimeToLive()).isEqualTo(Duration.ofMinutes(10));
        assertThat(bff.getTokenSettings().getRefreshTokenTimeToLive()).isEqualTo(Duration.ofDays(7));
        assertThat(bff.getTokenSettings().isReuseRefreshTokens()).isTrue();

        assertThat(bff.getClientSecret()).isNotEqualTo(BFF_SECRET);
        assertThat(passwordEncoder.matches(BFF_SECRET, bff.getClientSecret())).isTrue();

        // Service Client
        assertThat(service.getAuthorizationGrantTypes()).containsExactly(AuthorizationGrantType.CLIENT_CREDENTIALS);
        assertThat(service.getScopes()).containsExactly("service.read");
        assertThat(service.getClientSecret()).isNotEqualTo(SERVICE_SECRET);
        assertThat(passwordEncoder.matches(
                SERVICE_SECRET,
                service.getClientSecret()
        )).isTrue();
    }

    @Test
    void shouldNotOverwriteClientsWhenInitializerRunsAgain() throws Exception {
        initializeClients();
        RegisteredClient originalBff = getClient(BFF_ID);
        RegisteredClient originalService = getClient(SERVICE_ID);

        initializeClients();
        RegisteredClient reloadedBff = getClient(BFF_ID);
        RegisteredClient reloadedService = getClient(SERVICE_ID);

        assertThat(reloadedBff.getId()).isEqualTo(originalBff.getId());
        assertThat(reloadedService.getId()).isEqualTo(originalService.getId());

        assertThat(reloadedBff.getClientSecret()).isEqualTo(originalBff.getClientSecret());
        assertThat(reloadedService.getClientSecret()).isEqualTo(originalService.getClientSecret());

        Integer count = jdbcTemplate.queryForObject(
                """
                        SELECT COUNT(*)
                        FROM oauth2_registered_client
                        WHERE client_id IN (?, ?)
                        """,
                Integer.class,
                BFF_ID,
                SERVICE_ID
        );
        assertThat(count).isEqualTo(2);
    }

    @Test
    void shouldRegisterOnlyMissingClient() throws Exception {
        DevRegisteredClientInitializer initializer = createInitializer();

        RegisteredClient existingBff = RegisteredClient
                .withId("existing-bff-id")
                .clientId(BFF_ID)
                .clientSecret(passwordEncoder.encode(BFF_SECRET))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri(REDIRECT_URI)
                .scope("admin.read")
                .build();

        repository.save(existingBff);

        initializer.run(new DefaultApplicationArguments(new String[0]));

        RegisteredClient reloadedBff = getClient(BFF_ID);
        RegisteredClient service = getClient(SERVICE_ID);

        assertThat(reloadedBff.getId()).isEqualTo("existing-bff-id");
        assertThat(reloadedBff.getScopes()).containsExactly("admin.read");
        assertThat(reloadedBff.getClientSecret()).isEqualTo(existingBff.getClientSecret());
        assertThat(service.getAuthorizationGrantTypes()).containsExactly(AuthorizationGrantType.CLIENT_CREDENTIALS);

        Integer count = jdbcTemplate.queryForObject(
                """
                SELECT COUNT(*)
                FROM oauth2_registered_client
                WHERE client_id IN (?, ?)
                """,
                Integer.class,
                BFF_ID,
                SERVICE_ID
        );
        assertThat(count).isEqualTo(2);
    }
}

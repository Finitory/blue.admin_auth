package io.logicalerror.admin_auth.security.client;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;

public class DevRegisteredClientInitializerTest {

    private RegisteredClientRepository repository;
    private PasswordEncoder passwordEncoder;
    private DevRegisteredClientInitializer initializer;

    @BeforeEach
    void setUp() {
        repository = mock(RegisteredClientRepository.class);
        passwordEncoder = new BCryptPasswordEncoder();

        DevClientProperties properties = new DevClientProperties(
                "bff-test-secret",
                "service-test-secret",
                "http://localhost:12000/login/oauth2/code/admin-auth"
        );

        initializer = new DevRegisteredClientInitializer(
                repository, passwordEncoder, properties
        );
    }

    // Register Client 테스트
    @Test
    void shouldRegisterTwoClientsWithExpectedConfiguration() throws Exception {
        initializer.run(new DefaultApplicationArguments(new String[0]));

        ArgumentCaptor<RegisteredClient> captor = ArgumentCaptor.forClass(RegisteredClient.class);

        verify(repository, times(2)).save(captor.capture());

        RegisteredClient bff = captor.getAllValues().stream()
                .filter(client -> client.getClientId().equals("admin-bff"))
                .findFirst()
                .orElseThrow();

        RegisteredClient service = captor.getAllValues().stream()
                .filter(client -> client.getClientId().equals("admin-service-dev"))
                .findFirst()
                .orElseThrow();

        assertThat(bff.getAuthorizationGrantTypes()).contains(
                AuthorizationGrantType.AUTHORIZATION_CODE,
                AuthorizationGrantType.REFRESH_TOKEN
        );
        assertThat(bff.getClientSettings().isRequireProofKey()).isTrue();
        assertThat(bff.getClientSettings().isRequireAuthorizationConsent()).isFalse();
        assertThat(bff.getScopes())
                .containsExactlyInAnyOrder(
                        OidcScopes.OPENID,
                        OidcScopes.PROFILE,
                        "admin.read",
                        "admin.write"
                );
        assertThat(bff.getRedirectUris()).containsExactly("http://localhost:12000/login/oauth2/code/admin-auth");
        assertThat(passwordEncoder.matches("bff-test-secret", bff.getClientSecret())).isTrue();

        assertThat(service.getAuthorizationGrantTypes()).containsExactly(AuthorizationGrantType.CLIENT_CREDENTIALS);
        assertThat(service.getScopes()).containsExactly("service.read");
        assertThat(passwordEncoder.matches("service-test-secret", service.getClientSecret())).isTrue();
    }

    @Test
    void shouldNotOverwriteExistingClients() throws Exception {
        when(repository.findByClientId("admin-bff")).thenReturn(mock(RegisteredClient.class));
        when(repository.findByClientId("admin-service-dev")).thenReturn(mock(RegisteredClient.class));

        initializer.run(new DefaultApplicationArguments(new String[0]));

        verify(repository, never()).save(any());
    }
}

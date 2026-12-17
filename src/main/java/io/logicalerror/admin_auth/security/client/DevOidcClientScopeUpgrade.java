package io.logicalerror.admin_auth.security.client;

import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Component;

@Component
@Profile("dev")
@Order(100)
@ConditionalOnProperty(
        prefix = "blue.auth.dev-clients",
        name = "upgrade-oidc-scopes",
        havingValue = "true"
)
public class DevOidcClientScopeUpgrade implements ApplicationRunner {

    private static final String BFF_CLIENT_ID = "admin-bff";

    private final RegisteredClientRepository clientRepository;

    public DevOidcClientScopeUpgrade(RegisteredClientRepository clientRepository) {
        this.clientRepository = clientRepository;
    }

    @Override
    public void run(ApplicationArguments args) throws Exception {
        upgrade();
    }

    public boolean upgrade() {
        RegisteredClient existing = clientRepository.findByClientId(BFF_CLIENT_ID);

        if (existing == null) {
            throw new IllegalStateException("Cannot upgrade missing client: " + BFF_CLIENT_ID);
        }

        if (existing.getScopes().contains(OidcScopes.OPENID)
                && existing.getScopes().contains(OidcScopes.PROFILE)) {
            return false;
        }

        RegisteredClient updated = RegisteredClient
                .from(existing)
                .scope(OidcScopes.OPENID)
                .scope(OidcScopes.PROFILE)
                .build();

        clientRepository.save(updated);

        return true;
    }

}

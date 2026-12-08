package io.logicalerror.admin_auth.security.client;

import jakarta.validation.constraints.NotBlank;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "blue.auth.dev-clients")
public record DevClientProperties(
        @NotBlank
        String bffSecret,
        @NotBlank
        String serviceSecret,
        @NotBlank
        String bffRedirectUri
) {
}

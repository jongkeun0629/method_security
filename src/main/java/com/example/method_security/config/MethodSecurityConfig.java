package com.example.method_security.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;

/**
 * Method Security 활성화 설정
 */
@Configuration
@EnableMethodSecurity(
        prePostEnabled = true,    // @PreAuthorize, @PostAuthorize 활성화
        securedEnabled = true,    // @Secured 활성화
        jsr250Enabled = true      // @RolesAllowed 활성화
)
public class MethodSecurityConfig {
    // 커스텀 설정이 필요한 경우 여기서 구현
    // 예: 커스텀 PermissionEvaluator, AccessDecisionManager 등
}

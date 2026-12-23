package com.stockflow.config;

import com.stockflow.entity.Role;
import com.stockflow.entity.User;

import com.stockflow.enums.RoleName;

import com.stockflow.repository.RoleRepository;
import com.stockflow.repository.UserRepository;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;

import org.springframework.security.crypto.password.PasswordEncoder;

import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

@Component
@RequiredArgsConstructor
@Slf4j
public class DataInitializer implements CommandLineRunner {

    private final RoleRepository roleRepository;

    private final UserRepository userRepository;

    private final PasswordEncoder passwordEncoder;

    @Value("${application.admin.enabled:false}")
    private boolean adminEnabled;

    @Value("${application.admin.full-name:StockFlow Admin}")
    private String adminFullName;

    @Value("${application.admin.email:admin@stockflow.tn}")
    private String adminEmail;

    @Value("${application.admin.password:}")
    private String adminPassword;

    @Override
    @Transactional
    public void run(String... args) {

        // Verify roles created by Flyway
        initializeRoles();

        // Create initial administrator if enabled
        if (adminEnabled) {

            initializeAdmin();
        }
    }

    private void initializeRoles() {

        for (RoleName roleName : RoleName.values()) {

            if (!roleRepository.existsByName(roleName)) {

                throw new IllegalStateException(
                        "Missing role: " + roleName
                                + ". Verify Flyway role migration."
                );
            }
        }

        log.info("StockFlow roles verified successfully");
    }

    private void initializeAdmin() {

        String email = adminEmail
                .trim()
                .toLowerCase(Locale.ROOT);

        // Do not overwrite an existing account
        if (userRepository.existsByEmailIgnoreCase(email)) {

            log.info("Initial admin email already exists");

            return;
        }

        // Bootstrap only when no users exist
        if (userRepository.count() > 0) {

            log.warn(
                    "Admin initialization skipped: users already exist"
            );

            return;
        }

        validateAdminPassword();

        Role adminRole = roleRepository
                .findByName(RoleName.ROLE_ADMIN)
                .orElseThrow(() ->
                        new IllegalStateException(
                                "ROLE_ADMIN does not exist"
                        )
                );

        User admin = new User();

        admin.setFullName(adminFullName.trim());

        admin.setEmail(email);

        admin.setPasswordHash(
                passwordEncoder.encode(adminPassword)
        );

        admin.setRole(adminRole);

        admin.setActive(true);

        userRepository.save(admin);

        log.info(
                "StockFlow administrator created successfully"
        );
    }

    private void validateAdminPassword() {

        if (adminPassword == null ||
                adminPassword.length() < 12) {

            throw new IllegalStateException(
                    "Initial admin password must contain "
                            + "at least 12 characters"
            );
        }

        if (adminPassword.getBytes(
                StandardCharsets.UTF_8).length > 72) {

            throw new IllegalStateException(
                    "Admin password must not exceed 72 bytes"
            );
        }
    }
}

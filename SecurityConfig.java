package com.stockflow.config;

import com.stockflow.security.CustomUserDetailsService;
import com.stockflow.security.JwtAuthenticationFilter;
import com.stockflow.security.JwtAuthenticationEntryPoint;
import com.stockflow.security.JwtAccessDeniedHandler;

import lombok.RequiredArgsConstructor;

import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfigurationSource;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthenticationFilter;
    private final CustomUserDetailsService userDetailsService;
    private final JwtAuthenticationEntryPoint authenticationEntryPoint;
    private final JwtAccessDeniedHandler accessDeniedHandler;
    private final CorsConfigurationSource corsConfigurationSource;

    @Bean
    public SecurityFilterChain securityFilterChain(
            HttpSecurity http) throws Exception {

        http
                // Preserve the V5 Authorization-header-only Bearer JWT policy.
                .csrf(AbstractHttpConfigurer::disable)
                .cors(cors -> cors.configurationSource(corsConfigurationSource))
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .exceptionHandling(exception -> exception
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler))

                // Specific matches must precede broader matches.
                .authorizeHttpRequests(auth -> auth

                        // ==================================================
                        // PUBLIC ENDPOINTS AND SWAGGER
                        // ==================================================

                        .requestMatchers(
                                "/swagger-ui/**",
                                "/swagger-ui.html",
                                "/v3/api-docs/**",
                                "/v3/api-docs"
                        ).permitAll()

                        .requestMatchers(HttpMethod.GET,
                                "/",
                                "/api/health"
                        ).permitAll()

                        .requestMatchers(HttpMethod.POST,
                                "/api/auth/login"
                        ).permitAll()

                        // ==================================================
                        // USER MANAGEMENT - V5
                        // ==================================================

                        .requestMatchers(HttpMethod.GET,
                                "/api/users/me"
                        ).authenticated()

                        .requestMatchers(HttpMethod.PATCH,
                                "/api/users/me/password"
                        ).authenticated()

                        .requestMatchers(
                                "/api/users",
                                "/api/users/**"
                        ).hasRole("ADMIN")

                        // ==================================================
                        // DASHBOARD - V5
                        // ==================================================

                        .requestMatchers(HttpMethod.GET,
                                "/api/dashboard/admin"
                        ).hasRole("ADMIN")

                        .requestMatchers(HttpMethod.GET,
                                "/api/dashboard/manager"
                        ).hasRole("MANAGER")

                        // Employee-safe endpoints must precede management.
                        .requestMatchers(HttpMethod.GET,
                                "/api/dashboard/employee",
                                "/api/dashboard/stock-status",
                                "/api/dashboard/movements",
                                "/api/dashboard/warehouse/*/movements"
                        ).hasAnyRole("ADMIN", "MANAGER", "EMPLOYEE")

                        .requestMatchers(
                                "/api/dashboard",
                                "/api/dashboard/**"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        // ==================================================
                        // NOTIFICATIONS - V5
                        // ==================================================

                        .requestMatchers(
                                "/api/notifications",
                                "/api/notifications/**"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        // ==================================================
                        // PRODUCT CATALOG - V5
                        // ==================================================

                        .requestMatchers(HttpMethod.GET,
                                "/api/products",
                                "/api/products/**",
                                "/api/categories",
                                "/api/categories/**",
                                "/api/suppliers",
                                "/api/suppliers/**"
                        ).hasAnyRole("ADMIN", "MANAGER", "EMPLOYEE")

                        .requestMatchers(
                                "/api/products",
                                "/api/products/**",
                                "/api/categories",
                                "/api/categories/**",
                                "/api/suppliers",
                                "/api/suppliers/**"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        // ==================================================
                        // STOCK MOVEMENTS - V5
                        // ==================================================

                        .requestMatchers(HttpMethod.GET,
                                "/api/movements",
                                "/api/movements/**"
                        ).hasAnyRole("ADMIN", "MANAGER", "EMPLOYEE")

                        .requestMatchers(HttpMethod.POST,
                                "/api/movements"
                        ).hasAnyRole("ADMIN", "MANAGER", "EMPLOYEE")

                        // ==================================================
                        // WAREHOUSE MANAGEMENT - V5
                        // ==================================================

                        .requestMatchers(HttpMethod.GET,
                                "/api/warehouses/active/summary",
                                "/api/warehouses/default/summary"
                        ).hasAnyRole("ADMIN", "MANAGER", "EMPLOYEE")

                        .requestMatchers(HttpMethod.GET,
                                "/api/warehouses",
                                "/api/warehouses/**"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        .requestMatchers(HttpMethod.POST,
                                "/api/warehouses"
                        ).hasRole("ADMIN")

                        .requestMatchers(HttpMethod.PUT,
                                "/api/warehouses/*"
                        ).hasRole("ADMIN")

                        .requestMatchers(HttpMethod.PATCH,
                                "/api/warehouses/*/archive",
                                "/api/warehouses/*/restore",
                                "/api/warehouses/*/default"
                        ).hasRole("ADMIN")

                        // ==================================================
                        // WAREHOUSE STOCK - V5
                        // ==================================================

                        .requestMatchers(HttpMethod.GET,
                                "/api/warehouse-stocks/warehouse/*/summary",
                                "/api/warehouse-stocks/product/*/summary",
                                "/api/warehouse-stocks/warehouse/*/search/summary",
                                "/api/warehouse-stocks/product/*/quantity",
                                "/api/warehouse-stocks/warehouse/*/quantity"
                        ).hasAnyRole("ADMIN", "MANAGER", "EMPLOYEE")

                        .requestMatchers(HttpMethod.GET,
                                "/api/warehouse-stocks",
                                "/api/warehouse-stocks/**"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        .requestMatchers(HttpMethod.POST,
                                "/api/warehouse-stocks/warehouse/*/entry",
                                "/api/warehouse-stocks/warehouse/*/exit"
                        ).hasAnyRole("ADMIN", "MANAGER", "EMPLOYEE")

                        .requestMatchers(HttpMethod.POST,
                                "/api/warehouse-stocks",
                                "/api/warehouse-stocks/warehouse/*/adjust"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        .requestMatchers(HttpMethod.PATCH,
                                "/api/warehouse-stocks/warehouse/*/product/*/min-stock"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        .requestMatchers(HttpMethod.POST,
                                "/api/warehouse-stocks/product/*/synchronize"
                        ).hasRole("ADMIN")

                        // ==================================================
                        // STOCK TRANSFERS - V5
                        // Matches StockTransferController (/api/transfers).
                        // ==================================================

                        .requestMatchers(HttpMethod.GET,
                                "/api/transfers",
                                "/api/transfers/**"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        .requestMatchers(HttpMethod.POST,
                                "/api/transfers"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        .requestMatchers(HttpMethod.PATCH,
                                "/api/transfers/*/complete",
                                "/api/transfers/*/cancel"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        // ==================================================
                        // COMPANY SETTINGS - V6
                        // ==================================================

                        .requestMatchers(HttpMethod.GET,
                                "/api/company-settings"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        .requestMatchers(HttpMethod.PUT,
                                "/api/company-settings"
                        ).hasRole("ADMIN")

                        // ==================================================
                        // CUSTOMERS - V6
                        // ==================================================

                        .requestMatchers(HttpMethod.GET,
                                "/api/customers/summaries",
                                "/api/customers/*/summary"
                        ).hasAnyRole("ADMIN", "MANAGER", "EMPLOYEE")

                        .requestMatchers(HttpMethod.GET,
                                "/api/customers",
                                "/api/customers/*"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        .requestMatchers(HttpMethod.POST,
                                "/api/customers"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        .requestMatchers(HttpMethod.PUT,
                                "/api/customers/*"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        .requestMatchers(HttpMethod.PATCH,
                                "/api/customers/*/archive",
                                "/api/customers/*/restore"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        // ==================================================
                        // PURCHASE ORDERS - V6
                        // Employee summaries exclude purchase cost data.
                        // ==================================================

                        .requestMatchers(HttpMethod.GET,
                                "/api/purchase-orders/summaries",
                                "/api/purchase-orders/*/summary"
                        ).hasAnyRole("ADMIN", "MANAGER", "EMPLOYEE")

                        .requestMatchers(HttpMethod.GET,
                                "/api/purchase-orders",
                                "/api/purchase-orders/*"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        .requestMatchers(HttpMethod.POST,
                                "/api/purchase-orders"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        .requestMatchers(HttpMethod.PUT,
                                "/api/purchase-orders/*"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        .requestMatchers(HttpMethod.PATCH,
                                "/api/purchase-orders/*/confirm",
                                "/api/purchase-orders/*/cancel"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        // Purchase receipts (quantities, no purchase costs).
                        .requestMatchers(HttpMethod.GET,
                                "/api/purchase-orders/*/receipts",
                                "/api/purchase-receipts/*"
                        ).hasAnyRole("ADMIN", "MANAGER", "EMPLOYEE")

                        .requestMatchers(HttpMethod.POST,
                                "/api/purchase-orders/*/receipts"
                        ).hasAnyRole("ADMIN", "MANAGER", "EMPLOYEE")

                        // Supplier payments.
                        .requestMatchers(HttpMethod.GET,
                                "/api/purchase-orders/*/payments"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        .requestMatchers(HttpMethod.POST,
                                "/api/purchase-orders/*/payments"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        // ==================================================
                        // SALES ORDERS - V6
                        // Management includes purchase cost and gross profit.
                        // ==================================================

                        .requestMatchers(HttpMethod.GET,
                                "/api/sales-orders/management",
                                "/api/sales-orders/*/management"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        .requestMatchers(HttpMethod.GET,
                                "/api/sales-orders",
                                "/api/sales-orders/*"
                        ).hasAnyRole("ADMIN", "MANAGER", "EMPLOYEE")

                        .requestMatchers(HttpMethod.POST,
                                "/api/sales-orders"
                        ).hasAnyRole("ADMIN", "MANAGER", "EMPLOYEE")

                        .requestMatchers(HttpMethod.PUT,
                                "/api/sales-orders/*"
                        ).hasAnyRole("ADMIN", "MANAGER", "EMPLOYEE")

                        // The service enforces draft ownership for EMPLOYEE.
                        .requestMatchers(HttpMethod.PATCH,
                                "/api/sales-orders/*/confirm",
                                "/api/sales-orders/*/cancel"
                        ).hasAnyRole("ADMIN", "MANAGER", "EMPLOYEE")

                        // ==================================================
                        // INVOICES AND CUSTOMER PAYMENTS - V6
                        // ==================================================

                        .requestMatchers(HttpMethod.GET,
                                "/api/invoices",
                                "/api/invoices/*",
                                "/api/invoices/sale/*",
                                "/api/invoices/*/payments",
                                "/api/invoices/*/pdf"
                        ).hasAnyRole("ADMIN", "MANAGER", "EMPLOYEE")

                        .requestMatchers(
                                HttpMethod.POST,
                                "/api/invoices/*/payments"
                        ).hasAnyRole("ADMIN", "MANAGER", "EMPLOYEE")

                        // Employee-safe invoice-payment detail.
                        .requestMatchers(
                                HttpMethod.GET,
                                "/api/payments/*/invoice"
                        ).hasAnyRole("ADMIN", "MANAGER", "EMPLOYEE")

                        // Full payment detail.
                        .requestMatchers(
                                HttpMethod.GET,
                                "/api/payments/*"
                        ).hasAnyRole("ADMIN", "MANAGER")

                        // ==================================================
                        // V7 - AI STOCK FORECAST
                        // ==================================================

                        .requestMatchers(
                                HttpMethod.GET,
                                "/api/ai/stock-forecast"
                        ).hasAnyRole("ADMIN", "MANAGER", "EMPLOYEE")

                        // No unmapped/new endpoints are implicitly authorized.
                        .anyRequest().denyAll()
                )

                .authenticationProvider(authenticationProvider())

                // Register the existing JWT filter in Spring Security only.
                .addFilterBefore(
                        jwtAuthenticationFilter,
                        UsernamePasswordAuthenticationFilter.class
                );

        return http.build();
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }
    @Bean
    public AuthenticationProvider authenticationProvider() {
        DaoAuthenticationProvider provider =
                new DaoAuthenticationProvider(userDetailsService);
        provider.setPasswordEncoder(passwordEncoder());
        return provider;
    }

    @Bean
    public AuthenticationManager authenticationManager(
            AuthenticationConfiguration configuration) throws Exception {
        return configuration.getAuthenticationManager();
    }

    // Prevent duplicate servlet filter registration.
    @Bean
    public FilterRegistrationBean<JwtAuthenticationFilter> jwtFilterRegistration() {
        FilterRegistrationBean<JwtAuthenticationFilter> registration =
                new FilterRegistrationBean<>(jwtAuthenticationFilter);
        registration.setEnabled(false);
        return registration;
    }
}

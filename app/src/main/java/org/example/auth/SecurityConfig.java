package org.example.auth;

import lombok.Data;
import org.example.repository.UserRepository;
import org.example.service.UserDetailsServiceImpl;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;

import org.springframework.security.authentication.dao.DaoAuthenticationProvider;

import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;

import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;

import org.springframework.security.config.annotation.web.builders.HttpSecurity;

import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.CorsConfigurer;

import org.springframework.security.config.http.SessionCreationPolicy;

import org.springframework.security.core.userdetails.UserDetailsService;

import org.springframework.security.crypto.password.PasswordEncoder;

import org.springframework.security.web.SecurityFilterChain;

import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;



/*
    This class configures the entire Spring Security system.

    It defines:
    1. Which endpoints require authentication
    2. How authentication is performed
    3. Which filters run in the request pipeline
    4. Which password encoder is used
    5. Which UserDetailsService loads users
*/
@Configuration
@EnableMethodSecurity
@Data
public class SecurityConfig
{

        /*
            PasswordEncoder bean is injected here.

            This encoder is responsible for:

            1. Hashing passwords during signup
            2. Comparing login password with DB hash

            Example:
            raw password -> bcrypt hash -> stored in DB
        */
        @Autowired
        private final PasswordEncoder passwordEncoder;


        /*
            This is your custom implementation of UserDetailsService.

            Spring Security uses this service whenever it needs to
            load user information from the database.

            loadUserByUsername() method inside this class will be called
            during authentication.
        */
        @Autowired
        private final UserDetailsServiceImpl userDetailsServiceImpl;



        /*
            Creates a UserDetailsService bean.

            UserDetailsService is a Spring Security interface used to
            retrieve user information from a data source.

            Here we return our custom implementation.

            Flow:

            AuthenticationManager
                    ↓
            UserDetailsServiceImpl
                    ↓
            UserRepository
                    ↓
            Database
        */
        @Bean
        @Autowired
        public UserDetailsService userDetailsService(
                UserRepository userRepository,
                PasswordEncoder passwordEncoder)
        {
                return new UserDetailsServiceImpl(userRepository, passwordEncoder);
        }



        /*
            This method builds the Security Filter Chain.

            Spring Security processes every request through a series of filters.

            This method defines:
            - which filters run
            - which endpoints are public
            - session policy
            - authentication provider
            - JWT filter position
        */
        @Bean
        public SecurityFilterChain securityFilterChain(
                HttpSecurity http,
                JwtAuthFilter jwtAuthFilter) throws Exception
        {

                return http

                        /*
                            Disable CSRF protection.

                            CSRF is useful for session-based authentication,
                            but unnecessary when using JWT tokens.
                        */
                        .csrf(AbstractHttpConfigurer::disable)


                        /*
                            Disable default CORS configuration.

                            Usually CORS is configured separately in a global config.
                        */
                        .cors(CorsConfigurer::disable)


                        /*
                            Define authorization rules for HTTP endpoints.
                        */
                        .authorizeHttpRequests(auth -> auth

                                /*
                                    These endpoints are public.

                                    Anyone can access them without authentication.
                                */
                                .requestMatchers(
                                        "/auth/v1/login",
                                        "/auth/v1/refreshToken",
                                        "/auth/v1/signup"
                                ).permitAll()

                                /*
                                    Any other endpoint requires authentication.
                                */
                                .anyRequest().authenticated()
                        )


                        /*
                            Configure session management.

                            STATELESS means:

                            Spring will NOT create HTTP sessions.

                            Every request must carry authentication
                            information (usually JWT token).
                        */
                        .sessionManagement(sess ->
                                sess.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
                        )


                        /*
                            Enable HTTP Basic authentication.

                            Mainly useful for debugging or simple API clients.

                            Authorization header example:

                            Authorization: Basic base64(username:password)
                        */
                        .httpBasic(Customizer.withDefaults())


                        /*
                            Insert the custom JWT filter before the
                            UsernamePasswordAuthenticationFilter.

                            Why?

                            Because JWT authentication should happen
                            before Spring tries username/password login.
                        */
                        .addFilterBefore(
                                jwtAuthFilter,
                                UsernamePasswordAuthenticationFilter.class
                        )


                        /*
                            Register the AuthenticationProvider used
                            by Spring Security to authenticate users.
                        */
                        .authenticationProvider(authenticationProvider())


                        /*
                            Build and return the configured filter chain.
                        */
                        .build();
        }



        /*
            Defines the AuthenticationProvider.

            AuthenticationProvider is responsible for
            validating user credentials.

            We use DaoAuthenticationProvider which works with:

            - UserDetailsService
            - PasswordEncoder

            Authentication flow:

            login request
                ↓
            DaoAuthenticationProvider
                ↓
            UserDetailsServiceImpl.loadUserByUsername()
                ↓
            get password from database
                ↓
            PasswordEncoder.matches()
        */
        @Bean
        public AuthenticationProvider authenticationProvider()
        {

                DaoAuthenticationProvider authenticationProvider =
                        new DaoAuthenticationProvider();

        /*
            Set the service used to load user details.
        */
                authenticationProvider.setUserDetailsService(userDetailsServiceImpl);


        /*
            Set password encoder used to verify passwords.
        */
                authenticationProvider.setPasswordEncoder(passwordEncoder);

                return authenticationProvider;
        }



        /*
            Provides the AuthenticationManager bean.

            AuthenticationManager is the main component
            responsible for handling authentication requests.

            Example usage in login service:

            authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(username, password)
            );

            It internally delegates authentication to the
            configured AuthenticationProvider.
        */
        @Bean
        public AuthenticationManager authenticationManager(
                AuthenticationConfiguration config) throws Exception
        {
                return config.getAuthenticationManager();
        }

}
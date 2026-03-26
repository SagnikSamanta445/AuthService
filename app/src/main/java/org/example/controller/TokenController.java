package org.example.controller;

import org.example.entities.RefreshToken;
import org.example.request.AuthRequestDTO;
import org.example.request.RefreshTokenRequestDTO;
import org.example.response.JWTResponseDTO;
import org.example.service.JwtService;
import org.example.service.RefreshTokenService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;

/**
 * @TokenController
 *
 *  This controller handles authentication-related APIs such as:
 *
 * @1. User login
 * @2. Refreshing expired access tokens using refresh tokens
 *
 * It works together with Spring Security's AuthenticationManager,
 * JWT service, and RefreshToken service.
 */
@Controller
public class TokenController
{

    /// @AuthenticationManager :
    /// Core Spring Security component responsible for verifying
    /// user credentials.
    /// It delegates authentication to configured providers such as:
    /// - DaoAuthenticationProvider
    /// - UserDetailsService
    /// - PasswordEncoder
    ///
    /// @In short:
    /// username + password &rarr; AuthenticationManager &rarr; validate user
    @Autowired
    private AuthenticationManager authenticationManager;


    /// @RefreshTokenService
    ///
    /// @Responsible for:
    /// - Creating refresh tokens
    /// - Validating refresh tokens
    /// - Checking expiration
    /// - Fetching tokens from the database
    @Autowired
    private RefreshTokenService refreshTokenService;


    /// @JwtService
    /// @Responsible for
    /// - creating JWT access tokens.
    /// Access tokens are short-lived tokens used to authenticate
    /// requests to protected APIs.
    @Autowired
    private JwtService jwtService;



    /// @LOGIN API
    /// @Endpoint: POST /auth/v1/login
    /// @Workflow:
    /// 1. Client sends username and password.
    /// 2. Spring Security authenticates the credentials.
    /// 3. If authentication succeeds:
    ///      - A JWT access token is generated.
    ///      - A refresh token is created and stored in the database.
    /// 4. Both tokens are returned to the client.
    /// @Example Request:
    /// {
    ///   "username": "user1",
    ///  "password": "password123"
    /// }
    @PostMapping("auth/v1/login")
    public ResponseEntity AuthenticateAndGetToken(@RequestBody AuthRequestDTO authRequestDTO){

        /*
         * UsernamePasswordAuthenticationToken
         *
         * This object wraps the credentials provided by the user.
         * It contains:
         *
         * - username
         * - password
         *
         * Spring Security uses it as the authentication request.
         */
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        authRequestDTO.getUsername(),
                        authRequestDTO.getPassword()
                )
        );


        /*
         * If authentication succeeds,
         * Spring Security returns an authenticated Authentication object.
         */
        if(authentication.isAuthenticated()){

            /*
             * Create a refresh token for the user.
             * This token is typically long-lived and stored in DB.
             */
            RefreshToken refreshToken = refreshTokenService.createRefreshToken(authRequestDTO.getUsername());


            /*
             * Generate a JWT access token.
             * This token will be used by the client in the Authorization header.
             */
            return new ResponseEntity<>(
                    JWTResponseDTO.builder()
                            .accessToken(jwtService.generateToken(authRequestDTO.getUsername()))
                            .token(refreshToken.getToken())
                            .build(),
                    HttpStatus.OK
            );

        } else {

            /*
             * If authentication fails (which normally throws an exception),
             * return a generic error response.
             */
            return new ResponseEntity<>("Exception in User Service", HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }



    /// @REFRESH TOKEN API
    /// @Endpoint: POST /auth/v1/refreshToken
    /// @Purpose:
    /// Generate a new JWT access token using a valid refresh token.
    /// This avoids forcing the user to login again when the access token expires.
    /// @Example Request:
    /// {
    ///   "token": "refreshTokenString"
    /// }
    @PostMapping("auth/v1/refreshToken")
    public JWTResponseDTO refreshToken(@RequestBody RefreshTokenRequestDTO refreshTokenRequestDTO){

        /*
         * Steps in refresh token flow:
         *
         * 1. Find refresh token in database
         * 2. Verify token expiration
         * 3. Get associated user
         * 4. Generate new JWT access token
         */
        return refreshTokenService.findByToken(refreshTokenRequestDTO.getToken())

                /*
                 * Verify that the refresh token has not expired.
                 * If expired, an exception will be thrown.
                 */
                .map(refreshTokenService::verifyExpiration)

                /*
                 * Extract the associated user from the refresh token.
                 */
                .map(RefreshToken::getUserInfo)

                /*
                 * Generate a new access token for that user.
                 */
                .map(userInfo -> {

                    String accessToken = jwtService.generateToken(userInfo.getUserName());

                    return JWTResponseDTO.builder()
                            .accessToken(accessToken)
                            .token(refreshTokenRequestDTO.getToken())
                            .build();
                })

                /*
                 * If refresh token is not found in the database,
                 * throw an exception.
                 */
                .orElseThrow(() -> new RuntimeException("Refresh Token is not in DB..!!"));
    }

}
package org.example.controller;

import lombok.AllArgsConstructor;
import org.example.entities.RefreshToken;
import org.example.entities.UserInfo;
import org.example.model.UserInfoDto;
import org.example.response.JWTResponseDTO;
import org.example.service.JwtService;
import org.example.service.RefreshTokenService;
import org.example.service.UserDetailsServiceImpl;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * @RestController
 * Marks this class as a REST API controller.
 * Spring will automatically convert returned Java objects into JSON responses.
 */
@AllArgsConstructor
@RestController
public class AuthController
{

    /**
     * JwtService
     * Service responsible for creating and validating JWT access tokens.
     * Used here to generate a JWT token after successful signup.
     */
    @Autowired
    private JwtService jwtService;

    /** RefreshTokenService
     * Handles refresh token creation, storage, and validation.
     * Refresh tokens allow the client to obtain a new access token
     * without forcing the user to login again.
     */
    @Autowired
    private RefreshTokenService refreshTokenService;

    /**
     * UserDetailsServiceImpl
     * Custom service responsible for user-related operations such as:
     *  - Registering a new user
     *  - Loading user details for authentication
     */
    @Autowired
    private UserDetailsServiceImpl userDetailsService;


    /**
     * Signup API Endpoint
     *
     * @URL: POST /auth/v1/signup
     *
     * This endpoint performs the following steps:
     * @1. Accepts user registration data from the request body.
     * @2. Attempts to register the user using UserDetailsServiceImpl.
     * @3. If the user already exists, returns an error.
     * @4. If registration succeeds:
     *      - Creates a refresh token
     *      - Generates a JWT access token
     * 5. Returns both tokens in the response.
     *
     * @RequestBody
     * Automatically converts incoming JSON into a UserInfoDto object.
     */
    @PostMapping("auth/v1/signup")
    public ResponseEntity SignUp(@RequestBody UserInfoDto userInfoDto){

        try{

            /*
             * @registerUser(...)
             *
             * Calls the service layer to create a new user in the database.
             * The DTO contains user details such as username, password, etc.
             *
             * @Expected behavior:
             * - If user does not exist → user is created
             * - If user already exists → return false
             */
            UserInfo isSignUped = userDetailsService.registerUser(userInfoDto);


            /*
             * If the service indicates the user already exists,
             * return HTTP 400 (Bad Request)
             */
            if(Boolean.FALSE.equals(isSignUped)){
                return new ResponseEntity<>("Already Exist", HttpStatus.BAD_REQUEST);
            }


            /*
             * Create a refresh token for the registered user.
             *
             * Refresh tokens are typically long-lived and stored in DB.
             * They allow issuing new JWT access tokens without login.
             */
            RefreshToken refreshToken = refreshTokenService.createRefreshToken(userInfoDto.getUserName());


            /*
             * Generate a JWT access token for the user.
             *
             * Access tokens are short-lived tokens used for authentication
             * when accessing protected endpoints.
             */
            String jwtToken = jwtService.generateToken(userInfoDto.getUserName());


            /*
             * Build the response object containing:
             *
             * accessToken -> JWT token used for authentication
             * token       -> refresh token used to obtain new access tokens
             */
            return new ResponseEntity<>(
                    JWTResponseDTO.builder()
                            .accessToken(jwtToken)
                            .token(refreshToken.getToken())
                            .build(),
                    HttpStatus.OK
            );

        }catch (Exception ex){

            /*
             * Generic exception handler.
             * If any unexpected error occurs during signup
             * (DB error, token generation failure, etc.),
             * return HTTP 500.
             */
            return new ResponseEntity<>("Exception in User Service", HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }

}
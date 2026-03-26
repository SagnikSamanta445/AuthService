package org.example.auth;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.AllArgsConstructor;
import lombok.Data;
import org.example.service.JwtService;
import org.example.service.UserDetailsServiceImpl;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * JwtAuthFilter is a custom filter that intercepts every HTTP request.
 * It extends OncePerRequestFilter to guarantee a single execution per request dispatch.
 */
@Component
@AllArgsConstructor
@Data
public class JwtAuthFilter extends OncePerRequestFilter {

    @Autowired
    private final JwtService jwtService; // Utility class for generating/validating/extracting JWT data

    @Autowired
    private final UserDetailsServiceImpl userDetailsService; // Service to load user data from the database

    /**
     * The core logic of the filter. This method checks the "Authorization" header.
     *  @param request  The incoming HTTP request
     * @param response The outgoing HTTP response
     * @param filterChain The chain of other filters to be executed after this one
     */
    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        // 1. Retrieve the 'Authorization' header from the request
        String authHeader = request.getHeader("Authorization");
        String token = null;
        String username = null;

        // 2. Check if the header exists and starts with "Bearer " (standard JWT prefix)
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            token = authHeader.substring(7); // Extract the actual token after "Bearer "
            username = jwtService.extractUsername(token); // Use JwtService to parse the username from the token
        }

        // 3. If a username was found and the user is NOT already authenticated in the SecurityContext
        if (username != null && SecurityContextHolder.getContext().getAuthentication() == null) {

            // Fetch UserDetails (roles/credentials) from the database using the username
            UserDetails userDetails = userDetailsService.loadUserByUsername(username);

            // 4. Validate the token against the user details (check expiry, signature, etc.)
            if (jwtService.validateToken(token, userDetails)) {

                // 5. Create an Authentication object which Spring Security uses to track the current user
                UsernamePasswordAuthenticationToken authenticationToken =
                        new UsernamePasswordAuthenticationToken(userDetails, null, userDetails.getAuthorities());

                // Add extra request-based details (like IP address, session ID) to the token
                authenticationToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));

                // 6. Update the SecurityContextHolder.
                // This effectively "logs in" the user for the remainder of this request.
                SecurityContextHolder.getContext().setAuthentication(authenticationToken);
            }
        }

        // 7. Always call doFilter so the request continues to the next filter or the Controller
        filterChain.doFilter(request, response);
    }
}
package org.example.service;

import org.checkerframework.checker.nullness.qual.NonNull;
import org.example.entities.RefreshToken;
import org.example.entities.UserInfo;
import org.example.repository.RefreshTokenRepository;
import org.example.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

@Service
public class RefreshTokenService {

    @Autowired
    RefreshTokenRepository refreshTokenRepository;  // saves/deletes token in DB

    @Autowired
    UserRepository userRepository;                  // fetches user from DB by username

    // Building Token
    public RefreshToken createRefreshToken(String username){
        UserInfo userInfoExtracted = userRepository.findByUserName(username);
        RefreshToken refreshToken = RefreshToken.builder()
                                    .userInfo(userInfoExtracted)                //  link token to this used
                                    .token(UUID.randomUUID().toString())        //  generate unique random token for this user
                .expiryDate(Instant.now().plus(Duration.ofDays(7)))             //  set expiry time (7 days)
                .build();

        //save to DB and return
        return  refreshTokenRepository.save(refreshToken);
    }

    //checking validation of token
    public RefreshToken verifyExpiration(@NonNull RefreshToken token){
        if(token.getExpiryDate().compareTo(Instant.now()) < 0){
            refreshTokenRepository.delete(token);
            throw new RuntimeException(token.getToken()+ "Refresh token expired");
        }
        return token;
    }

    public Optional<RefreshToken> findByToken(String token){
        return refreshTokenRepository.findByToken(token);
    }

}


package org.example.service;

import lombok.AllArgsConstructor;
import lombok.Data;
import org.example.entities.UserInfo;
import org.example.model.UserInfoDto;
import org.example.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

@Component
@AllArgsConstructor
@Data

public class UserDetailsServiceImpl implements UserDetailsService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        UserInfo user = userRepository.findByUserName(username);

        if (user == null) {
            throw new UsernameNotFoundException("could not found user..!!");
        }

        return new CustomUserDetails(user);
    }

    public UserInfo checkIfUserAlreadyExists(UserInfoDto userInfoDto) {
        return  userRepository.findByUserName(userInfoDto.getUserName());
    }

    public UserInfo registerUser(UserInfoDto userInfoDto) {

        // check if username already exists
        if (userRepository.existsByUserName(userInfoDto.getUserName())) {
            throw new RuntimeException("Username already taken");
        }

        // check if email already exists
        if (userRepository.existsByEmail(userInfoDto.getEmail())) {
            throw new RuntimeException("Email already registered");
        }

        UserInfo user = new UserInfo();

        user.setUserName(userInfoDto.getUserName());
        user.setPhoneNumber(userInfoDto.getPhoneNumber());
        user.setEmail(userInfoDto.getEmail());

        // encode password
        user.setPassword(
                passwordEncoder.encode(userInfoDto.getPassword())
        );

        return userRepository.save(user);
    }
}

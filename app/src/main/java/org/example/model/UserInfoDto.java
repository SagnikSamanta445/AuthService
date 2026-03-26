package org.example.model;

import com.fasterxml.jackson.databind.PropertyNamingStrategy;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import jakarta.validation.constraints.*;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
@JsonNaming(PropertyNamingStrategy.SnakeCaseStrategy.class)
public class UserInfoDto {

        @NotBlank(message = "Username is required")
        @Size(min = 3, max = 20)
        private String userName;

        @NotBlank(message = "Phone number required")
        @Pattern(regexp = "^[0-9]{10}$", message = "Phone must be 10 digits")
        private String phoneNumber;

        @NotBlank(message = "Email cannot be empty")

        @Email(message = "Invalid email format")

        @Pattern(
                regexp = "^[A-Za-z0-9._%+-]+@(gmail|outlook|yahoo)\\.com$",
                message = "Only gmail, outlook, yahoo emails allowed"
        )
        private String email;


        @NotBlank(message = "Password required")

        @Size(min = 8, max = 16)

        @Pattern(
                regexp = "^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d)(?=.*[@#$%^&+=!]).*$",
                message = "Password must contain upper, lower, digit and special character"
        )
        private String password;

}
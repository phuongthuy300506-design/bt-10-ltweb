package vn.iotstar.models;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import vn.iotstar.entity.Role;

@AllArgsConstructor
@NoArgsConstructor
@Data
public class RegisterUserModel {
    @NotBlank(message = "Email is required")
    @Email(message = "Email format is invalid")
    private String email;

    @NotBlank(message = "Password is required")
    @Size(min = 6, message = "Password must be at least 6 characters")
    private String password;

    @NotBlank(message = "Full name is required")
    @Size(max = 50, message = "Full name must not exceed 50 characters")
    private String fullName;

    private String images;

    private Role role;

    public RegisterUserModel(String email, String password, String fullName, String images) {
        this.email = email;
        this.password = password;
        this.fullName = fullName;
        this.images = images;
    }
}

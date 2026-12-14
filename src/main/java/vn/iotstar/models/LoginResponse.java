package vn.iotstar.models;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@AllArgsConstructor
@NoArgsConstructor
@Builder
@Data
public class LoginResponse {
    private String token;
    private String refreshToken;
    private long expiresIn;
    private long refreshExpiresIn;
    @Builder.Default
    private String tokenType = "Bearer";
    private String algorithm;
    private String keyId;
    private String jti;

    public String getToken() {
        return token;
    }
}

package vn.iotstar.models;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@AllArgsConstructor
@NoArgsConstructor
@Data
public class RevokeTokenRequest {
    private String token;
    private String refreshToken;
    private boolean revokeAll;
}

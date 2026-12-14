package vn.iotstar.models;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@AllArgsConstructor
@NoArgsConstructor
@Data
public class RevokeTokenRequest {
    private Integer tokenId;
    private Integer refreshTokenId;
    private String jti;
    private String token;
    private String refreshToken;
    private boolean revokeAll;

    public RevokeTokenRequest(String token, String refreshToken, boolean revokeAll) {
        this.token = token;
        this.refreshToken = refreshToken;
        this.revokeAll = revokeAll;
    }
}

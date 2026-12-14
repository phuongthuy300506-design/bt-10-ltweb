package vn.iotstar.models;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.List;

@AllArgsConstructor
@NoArgsConstructor
@Builder
@Data
public class TokenManagementResponse {
    private List<AccessTokenSummary> accessTokens;
    private List<RefreshTokenSummary> refreshTokens;

    @AllArgsConstructor
    @NoArgsConstructor
    @Builder
    @Data
    public static class AccessTokenSummary {
        private Integer id;
        private String jti;
        private String keyId;
        private String tokenFamily;
        private String tokenPreview;
        private boolean revoked;
        private boolean expired;
        private String revokedReason;
        private String ipAddress;
        private Instant createdAt;
        private Instant expiresAt;
        private Instant revokedAt;
    }

    @AllArgsConstructor
    @NoArgsConstructor
    @Builder
    @Data
    public static class RefreshTokenSummary {
        private Integer id;
        private String tokenFamily;
        private String tokenPreview;
        private boolean revoked;
        private boolean expired;
        private String revokedReason;
        private String ipAddress;
        private Instant createdAt;
        private Instant expiryDate;
        private Instant revokedAt;
        private String replacedByPreview;
    }
}

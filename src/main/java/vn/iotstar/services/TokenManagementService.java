package vn.iotstar.services;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.iotstar.entity.RefreshToken;
import vn.iotstar.entity.Token;
import vn.iotstar.entity.TokenType;
import vn.iotstar.entity.User;
import vn.iotstar.exceptions.TokenRefreshException;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.models.RevokeTokenRequest;
import vn.iotstar.models.TokenManagementResponse;
import vn.iotstar.repository.RefreshTokenRepository;
import vn.iotstar.repository.TokenRepository;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

@Service
public class TokenManagementService {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final TokenRepository tokenRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final JwtService jwtService;

    @Value("${security.jwt.refresh-expiration-time:604800000}")
    private long refreshExpirationMs;

    public TokenManagementService(
            TokenRepository tokenRepository,
            RefreshTokenRepository refreshTokenRepository,
            JwtService jwtService
    ) {
        this.tokenRepository = tokenRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.jwtService = jwtService;
    }

    @Transactional
    public LoginResponse issueSessionTokens(User user, String ipAddress, String userAgent) {
        String tokenFamily = UUID.randomUUID().toString();
        return createTokenPair(user, tokenFamily, ipAddress, userAgent);
    }

    /**
     * Validates and rotates the refresh token. Detects reuse of revoked tokens and revokes the session family.
     */
    @Transactional(noRollbackFor = TokenRefreshException.class)
    public LoginResponse refreshAccessToken(String requestRefreshToken, String ipAddress, String userAgent) {
        RefreshToken existingRefreshToken = refreshTokenRepository.findByToken(requestRefreshToken)
                .orElseThrow(() -> new TokenRefreshException("Refresh token does not exist"));

        User user = existingRefreshToken.getUser();
        Instant now = Instant.now();

        if (existingRefreshToken.isRevoked()) {
            revokeTokenFamily(existingRefreshToken.getTokenFamily(), now, "REUSE_DETECTED");
            throw new TokenRefreshException("Refresh token was already revoked. Session family has been revoked");
        }

        if (existingRefreshToken.isExpired()) {
            revokeRefreshTokenEntity(existingRefreshToken, now, null, "EXPIRED");
            throw new TokenRefreshException("Refresh token has expired. Please login again");
        }

        revokeActiveAccessTokensInFamily(existingRefreshToken.getTokenFamily(), now, "REFRESH_ROTATION");

        LoginResponse response = createTokenPair(user, existingRefreshToken.getTokenFamily(), ipAddress, userAgent);
        revokeRefreshTokenEntity(existingRefreshToken, now, response.getRefreshToken(), "ROTATED");

        return response;
    }

    @Transactional(readOnly = true)
    public boolean isAccessTokenActive(String jwtToken) {
        return tokenRepository.findByTokenHash(sha256Hex(jwtToken))
                .map(token -> !token.isExpired()
                        && !token.isRevoked()
                        && token.getExpiresAt().isAfter(Instant.now()))
                .orElse(false);
    }

    @Transactional
    public void logout(String accessToken, String refreshTokenValue) {
        Instant now = Instant.now();
        Token storedToken = null;

        if (accessToken != null && !accessToken.isBlank()) {
            storedToken = tokenRepository.findByTokenHash(sha256Hex(accessToken)).orElse(null);
            if (storedToken != null && !storedToken.isRevoked()) {
                revokeAccessTokenEntity(storedToken, now, "USER_LOGOUT");
            }
        }

        if (refreshTokenValue != null && !refreshTokenValue.isBlank()) {
            refreshTokenRepository.findByToken(refreshTokenValue)
                    .ifPresent(rt -> revokeRefreshTokenEntity(rt, now, null, "USER_LOGOUT"));
        } else if (storedToken != null && storedToken.getTokenFamily() != null) {
            revokeActiveRefreshTokensInFamily(storedToken.getTokenFamily(), now, "USER_LOGOUT");
        }
    }

    @Transactional
    public int revokeTokens(RevokeTokenRequest request, String bearerToken, User currentUser) {
        Instant now = Instant.now();
        if (request != null && request.isRevokeAll() && currentUser != null) {
            return revokeAllUserTokens(currentUser, now, "USER_REVOKED_ALL");
        }

        int revokedCount = 0;

        if (request != null && request.getTokenId() != null) {
            Token byId = tokenRepository.findById(request.getTokenId()).orElse(null);
            if (canRevokeAccessToken(byId, currentUser)) {
                revokeAccessTokenEntity(byId, now, "USER_REVOKED");
                revokedCount++;
            }
        }

        if (request != null && request.getRefreshTokenId() != null) {
            RefreshToken rtById = refreshTokenRepository.findById(request.getRefreshTokenId()).orElse(null);
            if (canRevokeRefreshToken(rtById, currentUser)) {
                revokeRefreshTokenEntity(rtById, now, null, "USER_REVOKED");
                revokedCount++;
            }
        }

        if (request != null && request.getJti() != null && !request.getJti().isBlank()) {
            Token byJti = tokenRepository.findByJti(request.getJti()).orElse(null);
            if (canRevokeAccessToken(byJti, currentUser)) {
                revokeAccessTokenEntity(byJti, now, "USER_REVOKED");
                revokedCount++;
            }
        }

        String accessToken = (request != null && request.getToken() != null && !request.getToken().isBlank())
                ? request.getToken()
                : (revokedCount == 0 ? bearerToken : null);
        if (accessToken != null && !accessToken.isBlank()) {
            Token byToken = tokenRepository.findByTokenHash(sha256Hex(accessToken)).orElse(null);
            if (canRevokeAccessToken(byToken, currentUser)) {
                revokeAccessTokenEntity(byToken, now, "USER_REVOKED");
                revokedCount++;
            }
        }

        String refreshToken = request != null ? request.getRefreshToken() : null;
        if (refreshToken != null && !refreshToken.isBlank()) {
            RefreshToken byRefresh = refreshTokenRepository.findByToken(refreshToken).orElse(null);
            if (canRevokeRefreshToken(byRefresh, currentUser)) {
                revokeRefreshTokenEntity(byRefresh, now, null, "USER_REVOKED");
                revokedCount++;
            }
        }

        return revokedCount;
    }

    @Transactional(readOnly = true)
    public TokenManagementResponse getUserTokenSummary(User user) {
        Instant now = Instant.now();

        List<TokenManagementResponse.AccessTokenSummary> accessTokens = tokenRepository
                .findAllByUserIdOrderByCreatedAtDesc(user.getId())
                .stream()
                .map(t -> TokenManagementResponse.AccessTokenSummary.builder()
                        .id(t.getId())
                        .jti(t.getJti())
                        .keyId(t.getKeyId())
                        .tokenFamily(t.getTokenFamily())
                        .tokenPreview(maskToken(t.getToken()))
                        .revoked(t.isRevoked())
                        .expired(t.isExpired() || t.getExpiresAt().isBefore(now))
                        .revokedReason(t.getRevokedReason())
                        .ipAddress(t.getIpAddress())
                        .createdAt(t.getCreatedAt())
                        .expiresAt(t.getExpiresAt())
                        .revokedAt(t.getRevokedAt())
                        .build())
                .toList();

        List<TokenManagementResponse.RefreshTokenSummary> refreshTokens = refreshTokenRepository
                .findAllByUserIdOrderByCreatedAtDesc(user.getId())
                .stream()
                .map(r -> TokenManagementResponse.RefreshTokenSummary.builder()
                        .id(r.getId())
                        .tokenFamily(r.getTokenFamily())
                        .tokenPreview(maskToken(r.getToken()))
                        .revoked(r.isRevoked())
                        .expired(r.isExpired())
                        .revokedReason(r.getRevokedReason())
                        .ipAddress(r.getIpAddress())
                        .createdAt(r.getCreatedAt())
                        .expiryDate(r.getExpiryDate())
                        .revokedAt(r.getRevokedAt())
                        .replacedByPreview(maskToken(r.getReplacedByToken()))
                        .build())
                .toList();

        return TokenManagementResponse.builder()
                .accessTokens(accessTokens)
                .refreshTokens(refreshTokens)
                .build();
    }

    private LoginResponse createTokenPair(User user, String tokenFamily, String ipAddress, String userAgent) {
        String accessToken = jwtService.generateToken(user);
        String jti = jwtService.extractJti(accessToken);
        String keyId = jwtService.extractKeyId(accessToken);
        Instant expiresAt = jwtService.extractExpiration(accessToken).toInstant();

        Token tokenEntity = Token.builder()
                .user(user)
                .token(accessToken)
                .tokenHash(sha256Hex(accessToken))
                .jti(jti)
                .keyId(keyId)
                .tokenFamily(tokenFamily)
                .tokenType(TokenType.BEARER)
                .revoked(false)
                .expired(false)
                .ipAddress(truncate(ipAddress, 64))
                .userAgent(truncate(userAgent, 255))
                .expiresAt(expiresAt)
                .build();
        tokenRepository.save(tokenEntity);

        RefreshToken refreshToken = RefreshToken.builder()
                .user(user)
                .token(generateOpaqueToken())
                .tokenFamily(tokenFamily)
                .revoked(false)
                .ipAddress(truncate(ipAddress, 64))
                .userAgent(truncate(userAgent, 255))
                .expiryDate(Instant.now().plusMillis(refreshExpirationMs))
                .build();
        refreshTokenRepository.save(refreshToken);

        return LoginResponse.builder()
                .token(accessToken)
                .refreshToken(refreshToken.getToken())
                .expiresIn(jwtService.getExpirationTime())
                .refreshExpiresIn(refreshExpirationMs)
                .tokenType("Bearer")
                .algorithm(jwtService.getAlgorithm())
                .keyId(keyId)
                .jti(jti)
                .build();
    }

    private void revokeTokenFamily(String tokenFamily, Instant now, String reason) {
        revokeActiveAccessTokensInFamily(tokenFamily, now, reason);
        revokeActiveRefreshTokensInFamily(tokenFamily, now, reason);
    }

    private int revokeAllUserTokens(User user, Instant now, String reason) {
        List<Token> activeTokens = tokenRepository.findAllValidTokenByUser(user.getId());
        activeTokens.forEach(t -> revokeAccessTokenEntity(t, now, reason));
        tokenRepository.saveAll(activeTokens);

        List<RefreshToken> activeRefresh = refreshTokenRepository.findAllActiveByUserId(user.getId());
        activeRefresh.forEach(r -> revokeRefreshTokenEntity(r, now, null, reason));
        refreshTokenRepository.saveAll(activeRefresh);

        return activeTokens.size() + activeRefresh.size();
    }

    private void revokeActiveAccessTokensInFamily(String tokenFamily, Instant now, String reason) {
        List<Token> familyTokens = tokenRepository.findAllValidTokenByFamily(tokenFamily);
        if (!familyTokens.isEmpty()) {
            familyTokens.forEach(t -> revokeAccessTokenEntity(t, now, reason));
            tokenRepository.saveAll(familyTokens);
        }
    }

    private void revokeActiveRefreshTokensInFamily(String tokenFamily, Instant now, String reason) {
        List<RefreshToken> familyRefresh = refreshTokenRepository.findAllActiveByTokenFamily(tokenFamily);
        if (!familyRefresh.isEmpty()) {
            familyRefresh.forEach(r -> revokeRefreshTokenEntity(r, now, null, reason));
            refreshTokenRepository.saveAll(familyRefresh);
        }
    }

    private boolean canRevokeAccessToken(Token token, User currentUser) {
        return token != null
                && !token.isRevoked()
                && (currentUser == null || token.getUser().getId().equals(currentUser.getId()));
    }

    private boolean canRevokeRefreshToken(RefreshToken token, User currentUser) {
        return token != null
                && !token.isRevoked()
                && (currentUser == null || token.getUser().getId().equals(currentUser.getId()));
    }

    private void revokeAccessTokenEntity(Token token, Instant now, String reason) {
        token.setRevoked(true);
        token.setExpired(true);
        token.setRevokedAt(now);
        token.setRevokedReason(reason);
    }

    private void revokeRefreshTokenEntity(RefreshToken refreshToken, Instant now, String replacedBy, String reason) {
        refreshToken.setRevoked(true);
        refreshToken.setRevokedAt(now);
        refreshToken.setRevokedReason(reason);
        if (replacedBy != null) {
            refreshToken.setReplacedByToken(replacedBy);
        }
    }

    private String generateOpaqueToken() {
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String sha256Hex(String rawToken) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", e);
        }
    }

    private String maskToken(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        if (value.length() <= 18) {
            return value;
        }
        return value.substring(0, 10) + "..." + value.substring(value.length() - 6);
    }

    private String truncate(String value, int maxLen) {
        if (value == null) {
            return null;
        }
        return value.length() <= maxLen ? value : value.substring(0, maxLen);
    }
}

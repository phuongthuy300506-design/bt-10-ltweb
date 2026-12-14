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
import vn.iotstar.models.TokenManagementResponse;
import vn.iotstar.repository.RefreshTokenRepository;
import vn.iotstar.repository.TokenRepository;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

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

    /**
     * Generates and persists a new Nimbus JWT access token and a database refresh token.
     */
    @Transactional
    public LoginResponse issueSessionTokens(User user) {
        String accessToken = jwtService.generateToken(user);
        saveAccessToken(user, accessToken);

        RefreshToken refreshToken = createRefreshToken(user);

        return LoginResponse.builder()
                .token(accessToken)
                .refreshToken(refreshToken.getToken())
                .expiresIn(jwtService.getExpirationTime())
                .refreshExpiresIn(refreshExpirationMs)
                .tokenType("Bearer")
                .build();
    }

    /**
     * Validates and rotates the refresh token, revoking prior active access tokens for the user.
     */
    @Transactional(noRollbackFor = TokenRefreshException.class)
    public LoginResponse refreshAccessToken(String requestRefreshToken) {
        RefreshToken existingRefreshToken = refreshTokenRepository.findByToken(requestRefreshToken)
                .orElseThrow(() -> new TokenRefreshException("Refresh token does not exist"));

        User user = existingRefreshToken.getUser();
        Instant now = Instant.now();

        if (existingRefreshToken.isRevoked()) {
            // Reuse of an already-rotated or revoked refresh token revokes all active tokens for safety
            revokeAllUserTokens(user, now);
            throw new TokenRefreshException("Refresh token was already revoked. All active sessions have been revoked");
        }

        if (existingRefreshToken.isExpired()) {
            revokeRefreshTokenEntity(existingRefreshToken, now, null);
            throw new TokenRefreshException("Refresh token has expired. Please login again");
        }

        revokeAllAccessTokens(user.getId(), now);

        String newAccessToken = jwtService.generateToken(user);
        saveAccessToken(user, newAccessToken);

        RefreshToken newRefreshToken = createRefreshToken(user);
        revokeRefreshTokenEntity(existingRefreshToken, now, newRefreshToken.getToken());

        return LoginResponse.builder()
                .token(newAccessToken)
                .refreshToken(newRefreshToken.getToken())
                .expiresIn(jwtService.getExpirationTime())
                .refreshExpiresIn(refreshExpirationMs)
                .tokenType("Bearer")
                .build();
    }

    @Transactional(readOnly = true)
    public boolean isAccessTokenActive(String jwtToken) {
        return tokenRepository.findByToken(jwtToken)
                .map(token -> !token.isExpired() && !token.isRevoked())
                .orElse(false);
    }

    /**
     * Revokes the current access token and either the provided refresh token or all active refresh tokens of the user.
     */
    @Transactional
    public void logout(String accessToken, String refreshTokenValue) {
        Instant now = Instant.now();
        User tokenOwner = null;

        if (accessToken != null && !accessToken.isBlank()) {
            Token storedToken = tokenRepository.findByToken(accessToken).orElse(null);
            if (storedToken != null) {
                tokenOwner = storedToken.getUser();
                revokeAccessTokenEntity(storedToken, now);
            }
        }

        if (refreshTokenValue != null && !refreshTokenValue.isBlank()) {
            refreshTokenRepository.findByToken(refreshTokenValue)
                    .ifPresent(rt -> revokeRefreshTokenEntity(rt, now, null));
        } else if (tokenOwner != null) {
            revokeAllRefreshTokens(tokenOwner.getId(), now);
        }
    }

    /**
     * Revokes a specific access token, refresh token, or all tokens belonging to the authenticated user.
     */
    @Transactional
    public int revokeTokens(String accessToken, String refreshTokenValue, boolean revokeAll, User currentUser) {
        Instant now = Instant.now();
        int revokedCount = 0;

        if (revokeAll && currentUser != null) {
            return revokeAllUserTokens(currentUser, now);
        }

        if (accessToken != null && !accessToken.isBlank()) {
            Token storedToken = tokenRepository.findByToken(accessToken).orElse(null);
            if (storedToken != null && !storedToken.isRevoked()) {
                if (currentUser == null || storedToken.getUser().getId().equals(currentUser.getId())) {
                    revokeAccessTokenEntity(storedToken, now);
                    revokedCount++;
                }
            }
        }

        if (refreshTokenValue != null && !refreshTokenValue.isBlank()) {
            RefreshToken storedRefresh = refreshTokenRepository.findByToken(refreshTokenValue).orElse(null);
            if (storedRefresh != null && !storedRefresh.isRevoked()) {
                if (currentUser == null || storedRefresh.getUser().getId().equals(currentUser.getId())) {
                    revokeRefreshTokenEntity(storedRefresh, now, null);
                    revokedCount++;
                }
            }
        }

        return revokedCount;
    }

    @Transactional(readOnly = true)
    public TokenManagementResponse getUserTokenSummary(User user) {
        List<TokenManagementResponse.AccessTokenSummary> accessTokens = tokenRepository
                .findAllByUserIdOrderByCreatedAtDesc(user.getId())
                .stream()
                .map(t -> TokenManagementResponse.AccessTokenSummary.builder()
                        .id(t.getId())
                        .jti(t.getJti())
                        .tokenPreview(maskToken(t.getToken()))
                        .revoked(t.isRevoked())
                        .expired(t.isExpired() || t.getExpiresAt().isBefore(Instant.now()))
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
                        .tokenPreview(maskToken(r.getToken()))
                        .revoked(r.isRevoked())
                        .expired(r.isExpired())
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

    private void saveAccessToken(User user, String jwtToken) {
        Token token = Token.builder()
                .user(user)
                .token(jwtToken)
                .jti(jwtService.extractJti(jwtToken))
                .tokenType(TokenType.BEARER)
                .revoked(false)
                .expired(false)
                .expiresAt(jwtService.extractExpiration(jwtToken).toInstant())
                .build();
        tokenRepository.save(token);
    }

    private RefreshToken createRefreshToken(User user) {
        RefreshToken refreshToken = RefreshToken.builder()
                .user(user)
                .token(generateOpaqueToken())
                .revoked(false)
                .expiryDate(Instant.now().plusMillis(refreshExpirationMs))
                .build();
        return refreshTokenRepository.save(refreshToken);
    }

    private int revokeAllUserTokens(User user, Instant now) {
        return revokeAllAccessTokens(user.getId(), now) + revokeAllRefreshTokens(user.getId(), now);
    }

    private int revokeAllAccessTokens(Integer userId, Instant now) {
        List<Token> validTokens = tokenRepository.findAllValidTokenByUser(userId);
        if (validTokens.isEmpty()) {
            return 0;
        }
        validTokens.forEach(token -> revokeAccessTokenEntity(token, now));
        tokenRepository.saveAll(validTokens);
        return validTokens.size();
    }

    private int revokeAllRefreshTokens(Integer userId, Instant now) {
        List<RefreshToken> activeRefreshTokens = refreshTokenRepository.findAllActiveByUserId(userId);
        if (activeRefreshTokens.isEmpty()) {
            return 0;
        }
        activeRefreshTokens.forEach(rt -> revokeRefreshTokenEntity(rt, now, null));
        refreshTokenRepository.saveAll(activeRefreshTokens);
        return activeRefreshTokens.size();
    }

    private void revokeAccessTokenEntity(Token token, Instant now) {
        token.setRevoked(true);
        token.setExpired(true);
        token.setRevokedAt(now);
    }

    private void revokeRefreshTokenEntity(RefreshToken refreshToken, Instant now, String replacedBy) {
        refreshToken.setRevoked(true);
        refreshToken.setRevokedAt(now);
        if (replacedBy != null) {
            refreshToken.setReplacedByToken(replacedBy);
        }
    }

    private String generateOpaqueToken() {
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String maskToken(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        if (value.length() <= 16) {
            return value;
        }
        return value.substring(0, 10) + "..." + value.substring(value.length() - 6);
    }
}

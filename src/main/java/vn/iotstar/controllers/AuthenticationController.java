package vn.iotstar.controllers;

import com.nimbusds.jwt.SignedJWT;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import vn.iotstar.entity.User;
import vn.iotstar.exceptions.InvalidJwtTokenException;
import vn.iotstar.models.*;
import vn.iotstar.services.AuthenticationService;
import vn.iotstar.services.JwkService;
import vn.iotstar.services.TokenManagementService;

import java.text.ParseException;
import java.util.Map;

@RequestMapping("/auth")
@RestController
public class AuthenticationController {

    private final AuthenticationService authenticationService;
    private final TokenManagementService tokenManagementService;
    private final JwkService jwkService;

    public AuthenticationController(
            AuthenticationService authenticationService,
            TokenManagementService tokenManagementService,
            JwkService jwkService
    ) {
        this.authenticationService = authenticationService;
        this.tokenManagementService = tokenManagementService;
        this.jwkService = jwkService;
    }

    @PostMapping("/signup")
    @Transactional
    public ResponseEntity<User> register(@Valid @RequestBody RegisterUserModel registerUser) {
        User registeredUser = authenticationService.signup(registerUser);
        return ResponseEntity.ok(registeredUser);
    }

    @PostMapping(path = "/login")
    @Transactional
    public ResponseEntity<LoginResponse> authenticate(
            @Valid @RequestBody LoginUserModel loginUser,
            HttpServletRequest request
    ) {
        User authenticatedUser = authenticationService.authenticate(loginUser);
        LoginResponse loginResponse = tokenManagementService.issueSessionTokens(
                authenticatedUser,
                resolveClientIp(request),
                request.getHeader("User-Agent")
        );
        return ResponseEntity.ok(loginResponse);
    }

    @PostMapping("/refresh-token")
    public ResponseEntity<LoginResponse> refreshToken(
            @Valid @RequestBody RefreshTokenRequest refreshRequest,
            HttpServletRequest request
    ) {
        LoginResponse response = tokenManagementService.refreshAccessToken(
                refreshRequest.getRefreshToken(),
                resolveClientIp(request),
                request.getHeader("User-Agent")
        );
        return ResponseEntity.ok(response);
    }

    @PostMapping("/logout")
    public ResponseEntity<Map<String, String>> logout(
            HttpServletRequest request,
            @RequestBody(required = false) RevokeTokenRequest body
    ) {
        String accessToken = extractBearerToken(request);
        if (accessToken == null && body != null) {
            accessToken = body.getToken();
        }
        String refreshToken = body != null ? body.getRefreshToken() : null;

        tokenManagementService.logout(accessToken, refreshToken);
        return ResponseEntity.ok(Map.of("message", "Logged out and tokens revoked successfully"));
    }

    @PostMapping("/revoke")
    public ResponseEntity<Map<String, Object>> revokeToken(
            HttpServletRequest request,
            @RequestBody(required = false) RevokeTokenRequest body
    ) {
        User currentUser = getCurrentAuthenticatedUser();
        int revokedCount = tokenManagementService.revokeTokens(
                body,
                extractBearerToken(request),
                currentUser
        );
        return ResponseEntity.ok(Map.of(
                "message", "Token revocation processed",
                "revokedCount", revokedCount
        ));
    }

    @GetMapping("/tokens")
    public ResponseEntity<TokenManagementResponse> getMyTokens() {
        User currentUser = getCurrentAuthenticatedUser();
        return ResponseEntity.ok(tokenManagementService.getUserTokenSummary(currentUser));
    }

    @GetMapping("/inspect")
    public ResponseEntity<Map<String, Object>> inspectCurrentJwt(HttpServletRequest request) {
        String jwt = extractBearerToken(request);
        if (jwt == null) {
            throw new InvalidJwtTokenException("Missing Bearer token");
        }
        try {
            SignedJWT signedJWT = SignedJWT.parse(jwt);
            return ResponseEntity.ok(Map.of(
                    "header", signedJWT.getHeader().toJSONObject(),
                    "payload", signedJWT.getJWTClaimsSet().toJSONObject(),
                    "activeInDatabase", tokenManagementService.isAccessTokenActive(jwt)
            ));
        } catch (ParseException e) {
            throw new InvalidJwtTokenException("Malformed JWT token", e);
        }
    }

    @PostMapping("/keys/rotate")
    public ResponseEntity<Map<String, Object>> rotateSigningKey() {
        var newKey = jwkService.rotateKey();
        return ResponseEntity.ok(Map.of(
                "message", "Rotated RSA JWK signing key",
                "newKeyId", newKey.getKeyID(),
                "activeJwksCount", jwkService.getActiveKeyCount()
        ));
    }

    private String extractBearerToken(HttpServletRequest request) {
        String authHeader = request.getHeader("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            return authHeader.substring(7);
        }
        return null;
    }

    private String resolveClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }

    private User getCurrentAuthenticatedUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        return (User) authentication.getPrincipal();
    }
}

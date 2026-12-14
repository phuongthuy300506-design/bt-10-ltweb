package vn.iotstar.controllers;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import vn.iotstar.entity.User;
import vn.iotstar.models.*;
import vn.iotstar.services.AuthenticationService;
import vn.iotstar.services.TokenManagementService;

import java.util.Map;

@RequestMapping("/auth")
@RestController
public class AuthenticationController {

    private final AuthenticationService authenticationService;
    private final TokenManagementService tokenManagementService;

    public AuthenticationController(
            AuthenticationService authenticationService,
            TokenManagementService tokenManagementService
    ) {
        this.authenticationService = authenticationService;
        this.tokenManagementService = tokenManagementService;
    }

    @PostMapping("/signup")
    @Transactional
    public ResponseEntity<User> register(@Valid @RequestBody RegisterUserModel registerUser) {
        User registeredUser = authenticationService.signup(registerUser);
        return ResponseEntity.ok(registeredUser);
    }

    @PostMapping(path = "/login")
    @Transactional
    public ResponseEntity<LoginResponse> authenticate(@Valid @RequestBody LoginUserModel loginUser) {
        User authenticatedUser = authenticationService.authenticate(loginUser);
        LoginResponse loginResponse = tokenManagementService.issueSessionTokens(authenticatedUser);
        return ResponseEntity.ok(loginResponse);
    }

    @PostMapping("/refresh-token")
    public ResponseEntity<LoginResponse> refreshToken(@Valid @RequestBody RefreshTokenRequest request) {
        LoginResponse response = tokenManagementService.refreshAccessToken(request.getRefreshToken());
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
        String accessToken = (body != null && body.getToken() != null && !body.getToken().isBlank())
                ? body.getToken()
                : extractBearerToken(request);
        String refreshToken = body != null ? body.getRefreshToken() : null;
        boolean revokeAll = body != null && body.isRevokeAll();

        int revokedCount = tokenManagementService.revokeTokens(accessToken, refreshToken, revokeAll, currentUser);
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

    private String extractBearerToken(HttpServletRequest request) {
        String authHeader = request.getHeader("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            return authHeader.substring(7);
        }
        return null;
    }

    private User getCurrentAuthenticatedUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        return (User) authentication.getPrincipal();
    }
}

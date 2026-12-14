package vn.iotstar;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RefreshTokenRequest;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.models.RevokeTokenRequest;
import vn.iotstar.repository.RefreshTokenRepository;
import vn.iotstar.repository.TokenRepository;
import vn.iotstar.repository.UserRepository;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class AuthAndTokenManagementIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private TokenRepository tokenRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private UserRepository userRepository;

    @BeforeEach
    void cleanDb() {
        tokenRepository.deleteAll();
        refreshTokenRepository.deleteAll();
        userRepository.deleteAll();
    }

    @Test
    void fullNimbusJwtLifecycleWithRefreshAndRevokeInDatabase() throws Exception {
        // 1. Signup
        RegisterUserModel signup = new RegisterUserModel(
                "trungnh@hcmute.edu.vn",
                "123456",
                "Nguyen Huu Trung",
                null
        );
        mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(signup)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("trungnh@hcmute.edu.vn"))
                .andExpect(jsonPath("$.fullName").value("Nguyen Huu Trung"));

        // 2. Unauthenticated access to /users/me is forbidden
        mockMvc.perform(get("/users/me"))
                .andExpect(status().isForbidden());

        // 3. Login -> issues Nimbus JWT access token + DB refresh token
        LoginUserModel login = new LoginUserModel("trungnh@hcmute.edu.vn", "123456");
        MvcResult loginResult = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(login)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andReturn();

        JsonNode loginJson = objectMapper.readTree(loginResult.getResponse().getContentAsString());
        String accessToken1 = loginJson.get("token").asText();
        String refreshToken1 = loginJson.get("refreshToken").asText();

        assertThat(tokenRepository.findByToken(accessToken1)).isPresent();
        assertThat(refreshTokenRepository.findByToken(refreshToken1)).isPresent();

        // 4. Access protected endpoints with Nimbus Bearer token
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + accessToken1))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("trungnh@hcmute.edu.vn"));

        mockMvc.perform(get("/auth/tokens")
                        .header("Authorization", "Bearer " + accessToken1))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessTokens.length()").value(1))
                .andExpect(jsonPath("$.refreshTokens.length()").value(1));

        // 5. Refresh token -> rotates refresh token and revokes old access token
        MvcResult refreshResult = mockMvc.perform(post("/auth/refresh-token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RefreshTokenRequest(refreshToken1))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andReturn();

        JsonNode refreshJson = objectMapper.readTree(refreshResult.getResponse().getContentAsString());
        String accessToken2 = refreshJson.get("token").asText();
        String refreshToken2 = refreshJson.get("refreshToken").asText();

        assertThat(accessToken2).isNotEqualTo(accessToken1);
        assertThat(refreshToken2).isNotEqualTo(refreshToken1);
        assertThat(tokenRepository.findByToken(accessToken1).orElseThrow().isRevoked()).isTrue();
        assertThat(refreshTokenRepository.findByToken(refreshToken1).orElseThrow().isRevoked()).isTrue();

        // Old access token is rejected immediately
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + accessToken1))
                .andExpect(status().isUnauthorized());

        // New access token works
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + accessToken2))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("trungnh@hcmute.edu.vn"));

        // 6. Logout / revoke revokes current access token and refresh token in DB
        mockMvc.perform(post("/auth/logout")
                        .header("Authorization", "Bearer " + accessToken2)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new RevokeTokenRequest(null, refreshToken2, false))))
                .andExpect(status().isOk());

        assertThat(tokenRepository.findByToken(accessToken2).orElseThrow().isRevoked()).isTrue();
        assertThat(refreshTokenRepository.findByToken(refreshToken2).orElseThrow().isRevoked()).isTrue();

        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + accessToken2))
                .andExpect(status().isUnauthorized());

        // 7. Reusing a revoked refresh token fails with 403
        mockMvc.perform(post("/auth/refresh-token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RefreshTokenRequest(refreshToken2))))
                .andExpect(status().isForbidden());
    }

    @Test
    void refreshTokenReuseDetectionAndRevokeAllBehavior() throws Exception {
        RegisterUserModel signup = new RegisterUserModel(
                "student2@hcmute.edu.vn",
                "123456",
                "Student Two",
                null
        );
        mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(signup)))
                .andExpect(status().isOk());

        LoginUserModel login = new LoginUserModel("student2@hcmute.edu.vn", "123456");

        // Session A
        JsonNode sessionA = objectMapper.readTree(mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(login)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());

        String refreshA = sessionA.get("refreshToken").asText();

        // Rotate Session A -> Session A2
        JsonNode sessionA2 = objectMapper.readTree(mockMvc.perform(post("/auth/refresh-token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RefreshTokenRequest(refreshA))))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());

        String accessA2 = sessionA2.get("token").asText();
        String refreshA2 = sessionA2.get("refreshToken").asText();

        // Attempt to reuse already-rotated refreshA -> must fail and revoke Session A2 too
        mockMvc.perform(post("/auth/refresh-token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RefreshTokenRequest(refreshA))))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + accessA2))
                .andExpect(status().isUnauthorized());

        assertThat(refreshTokenRepository.findByToken(refreshA2).orElseThrow().isRevoked()).isTrue();

        // Login again and test /users/ + /auth/revoke with revokeAll=true
        JsonNode sessionB = objectMapper.readTree(mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(login)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
        String accessB = sessionB.get("token").asText();

        mockMvc.perform(get("/users/")
                        .header("Authorization", "Bearer " + accessB))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1));

        mockMvc.perform(post("/auth/revoke")
                        .header("Authorization", "Bearer " + accessB)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RevokeTokenRequest(null, null, true))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.revokedCount").value(2));

        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + accessB))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void invalidJwtTokenReturnsUnauthorizedProblemDetail() throws Exception {
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer invalid.jwt.token"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.description").value("The JWT signature or token is invalid"));
    }

    @Test
    void thymeleafPagesRenderSuccessfully() throws Exception {
        mockMvc.perform(get("/login"))
                .andExpect(status().isOk());

        mockMvc.perform(get("/user/profile"))
                .andExpect(status().isOk());
    }
}

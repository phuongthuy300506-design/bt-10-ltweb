package vn.iotstar.services;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.PlainHeader;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;
import vn.iotstar.entity.Role;
import vn.iotstar.entity.User;
import vn.iotstar.exceptions.InvalidJwtTokenException;
import vn.iotstar.exceptions.JwtTokenExpiredException;

import java.text.ParseException;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtServiceTest {

    private JwkService jwkService;
    private JwtService jwtService;
    private User user;

    @BeforeEach
    void setUp() {
        jwkService = new JwkService();
        jwkService.init();

        jwtService = new JwtService(jwkService);
        ReflectionTestUtils.setField(jwtService, "algorithm", "RS256");
        ReflectionTestUtils.setField(jwtService, "secretKey",
                "3cfa76ef14937c1c0ea519f8fc057a80fcd04a7420f8e8bcd0a7567c272e007b");
        ReflectionTestUtils.setField(jwtService, "jwtExpiration", 3600000L);
        ReflectionTestUtils.setField(jwtService, "issuer", "vn.iotstar.jwt.test");
        ReflectionTestUtils.setField(jwtService, "audience", "jwt-springboot3-client");

        user = new User();
        user.setId(1);
        user.setEmail("student@hcmute.edu.vn");
        user.setFullName("Student Test");
        user.setImages("/images/default-avatar.svg");
        user.setRole(Role.USER);
        user.setPassword("encoded");
    }

    @Test
    void generateAndValidateNimbusRs256SignedJwtWithKidAndClaims() throws ParseException {
        String token = jwtService.generateToken(user);

        SignedJWT parsed = SignedJWT.parse(token);
        assertThat(parsed.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
        assertThat(parsed.getHeader().getKeyID()).isEqualTo("key-1");
        assertThat(parsed.getJWTClaimsSet().getSubject()).isEqualTo("student@hcmute.edu.vn");
        assertThat(parsed.getJWTClaimsSet().getIssuer()).isEqualTo("vn.iotstar.jwt.test");
        assertThat(parsed.getJWTClaimsSet().getAudience()).contains("jwt-springboot3-client");
        assertThat(parsed.getJWTClaimsSet().getStringClaim("role")).isEqualTo("USER");
        assertThat(parsed.getJWTClaimsSet().getJWTID()).isNotBlank();

        assertThat(jwtService.isTokenValid(token, user)).isTrue();
        assertThat(jwtService.extractUsername(token)).isEqualTo("student@hcmute.edu.vn");
    }

    @Test
    void verifyOlderTokenRemainsValidAfterKeyRotation() {
        String tokenBeforeRotation = jwtService.generateToken(user);
        jwkService.rotateKey();
        String tokenAfterRotation = jwtService.generateToken(user);

        assertThat(jwtService.extractKeyId(tokenBeforeRotation)).isEqualTo("key-1");
        assertThat(jwtService.extractKeyId(tokenAfterRotation)).isEqualTo("key-2");
        assertThat(jwtService.isTokenValid(tokenBeforeRotation, user)).isTrue();
        assertThat(jwtService.isTokenValid(tokenAfterRotation, user)).isTrue();
    }

    @Test
    void supportHmacHs256ModeWhenConfigured() throws ParseException {
        ReflectionTestUtils.setField(jwtService, "algorithm", "HS256");
        String token = jwtService.generateToken(user);

        SignedJWT parsed = SignedJWT.parse(token);
        assertThat(parsed.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.HS256);
        assertThat(jwtService.isTokenValid(token, user)).isTrue();
    }

    @Test
    void rejectTamperedTokenSignature() {
        String token = jwtService.generateToken(user);
        String tampered = token.substring(0, token.length() - 4) + "abcd";

        assertThatThrownBy(() -> jwtService.extractUsername(tampered))
                .isInstanceOf(InvalidJwtTokenException.class);
    }

    @Test
    void rejectUnsignedAlgNoneToken() {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject("student@hcmute.edu.vn")
                .issuer("vn.iotstar.jwt.test")
                .audience("jwt-springboot3-client")
                .expirationTime(new Date(System.currentTimeMillis() + 60_000))
                .build();
        String plainJwt = new PlainJWT(new PlainHeader(), claims).serialize();

        assertThatThrownBy(() -> jwtService.extractUsername(plainJwt))
                .isInstanceOf(InvalidJwtTokenException.class);
    }

    @Test
    void rejectExpiredToken() {
        ReflectionTestUtils.setField(jwtService, "jwtExpiration", -10_000L);
        String expiredToken = jwtService.generateToken(user);

        assertThatThrownBy(() -> jwtService.extractUsername(expiredToken))
                .isInstanceOf(JwtTokenExpiredException.class);
    }
}

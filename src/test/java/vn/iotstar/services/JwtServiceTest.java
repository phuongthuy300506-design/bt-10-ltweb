package vn.iotstar.services;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.PlainHeader;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;
import vn.iotstar.entity.User;
import vn.iotstar.exceptions.InvalidJwtTokenException;
import vn.iotstar.exceptions.JwtTokenExpiredException;

import java.text.ParseException;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtServiceTest {

    private JwtService jwtService;
    private User user;

    @BeforeEach
    void setUp() {
        jwtService = new JwtService();
        ReflectionTestUtils.setField(jwtService, "secretKey",
                "3cfa76ef14937c1c0ea519f8fc057a80fcd04a7420f8e8bcd0a7567c272e007b");
        ReflectionTestUtils.setField(jwtService, "jwtExpiration", 3600000L);
        ReflectionTestUtils.setField(jwtService, "issuer", "vn.iotstar.jwt.test");

        user = new User();
        user.setId(1);
        user.setEmail("student@hcmute.edu.vn");
        user.setFullName("Student Test");
        user.setImages("/images/default-avatar.svg");
        user.setPassword("encoded");
    }

    @Test
    void generateAndValidateNimbusSignedJwt() throws ParseException {
        String token = jwtService.generateToken(user);

        SignedJWT parsed = SignedJWT.parse(token);
        assertThat(parsed.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.HS256);
        assertThat(parsed.getJWTClaimsSet().getSubject()).isEqualTo("student@hcmute.edu.vn");
        assertThat(parsed.getJWTClaimsSet().getIssuer()).isEqualTo("vn.iotstar.jwt.test");
        assertThat(parsed.getJWTClaimsSet().getJWTID()).isNotBlank();

        assertThat(jwtService.isTokenValid(token, user)).isTrue();
        assertThat(jwtService.extractUsername(token)).isEqualTo("student@hcmute.edu.vn");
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
                .expirationTime(new Date(System.currentTimeMillis() + 60_000))
                .build();
        String plainJwt = new PlainJWT(new PlainHeader(), claims).serialize();

        assertThatThrownBy(() -> jwtService.extractUsername(plainJwt))
                .isInstanceOf(InvalidJwtTokenException.class);
    }

    @Test
    void rejectExpiredToken() {
        ReflectionTestUtils.setField(jwtService, "jwtExpiration", -1000L);
        String expiredToken = jwtService.generateToken(user);

        assertThatThrownBy(() -> jwtService.extractUsername(expiredToken))
                .isInstanceOf(JwtTokenExpiredException.class);
    }
}

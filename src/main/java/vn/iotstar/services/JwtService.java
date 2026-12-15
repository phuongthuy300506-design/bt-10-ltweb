package vn.iotstar.services;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.JWSKeySelector;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;
import vn.iotstar.entity.User;
import vn.iotstar.exceptions.InvalidJwtTokenException;
import vn.iotstar.exceptions.JwtTokenExpiredException;

import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;

@Service
public class JwtService {

    private final JwkService jwkService;

    @Value("${security.jwt.secret-key}")
    private String secretKey;

    @Value("${security.jwt.expiration-time}")
    private long jwtExpiration;

    @Value("${security.jwt.issuer:vn.iotstar.jwt}")
    private String issuer;

    @Value("${security.jwt.audience:jwt-springboot3-client}")
    private String audience;

    @Value("${security.jwt.algorithm:RS256}")
    private String algorithm;

    public JwtService(JwkService jwkService) {
        this.jwkService = jwkService;
    }

    public String extractUsername(String token) {
        return extractClaim(token, JWTClaimsSet::getSubject);
    }

    public String extractJti(String token) {
        return extractClaim(token, JWTClaimsSet::getJWTID);
    }

    public Date extractExpiration(String token) {
        return extractClaim(token, JWTClaimsSet::getExpirationTime);
    }

    public String extractKeyId(String token) {
        try {
            return SignedJWT.parse(token).getHeader().getKeyID();
        } catch (ParseException e) {
            throw new InvalidJwtTokenException("Malformed JWT token", e);
        }
    }

    public String getAlgorithm() {
        return isHmacMode() ? JWSAlgorithm.HS256.getName() : JWSAlgorithm.RS256.getName();
    }

    public <T> T extractClaim(String token, Function<JWTClaimsSet, T> claimsResolver) {
        final JWTClaimsSet claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    public JWTClaimsSet verifyAndExtractAllClaims(String token) {
        return extractAllClaims(token);
    }

    public String generateToken(UserDetails userDetails) {
        return generateToken(new HashMap<>(), userDetails);
    }

    public String generateToken(Map<String, Object> extraClaims, UserDetails userDetails) {
        return buildToken(extraClaims, userDetails, jwtExpiration);
    }

    public long getExpirationTime() {
        return jwtExpiration;
    }

    private String buildToken(
            Map<String, Object> extraClaims,
            UserDetails userDetails,
            long expiration
    ) {
        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + expiration);

        JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder()
                .subject(userDetails.getUsername())
                .issuer(issuer)
                .audience(audience)
                .issueTime(now)
                .notBeforeTime(now)
                .expirationTime(expiryDate)
                .jwtID(UUID.randomUUID().toString());

        if (userDetails instanceof User user) {
            claimsBuilder.claim("name", user.getFullName());
            claimsBuilder.claim("role", user.getRole().name());
        }
        List<String> authorities = userDetails.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();
        claimsBuilder.claim("authorities", authorities);

        if (extraClaims != null) {
            extraClaims.forEach(claimsBuilder::claim);
        }

        try {
            JWSHeader header;
            JWSSigner signer;

            if (isHmacMode()) {
                header = new JWSHeader.Builder(JWSAlgorithm.HS256)
                        .type(JOSEObjectType.JWT)
                        .build();
                signer = new MACSigner(getSignInKeyBytes());
            } else {
                RSAKey signingKey = jwkService.getCurrentSigningKey();
                header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .type(JOSEObjectType.JWT)
                        .keyID(signingKey.getKeyID())
                        .build();
                signer = new RSASSASigner(signingKey);
            }

            SignedJWT signedJWT = new SignedJWT(header, claimsBuilder.build());
            signedJWT.sign(signer);
            return signedJWT.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException("Failed to sign JWT token using Nimbus JOSE+JWT", e);
        }
    }

    public boolean isTokenValid(String token, UserDetails userDetails) {
        final String username = extractUsername(token);
        return username != null
                && username.equals(userDetails.getUsername())
                && !isTokenExpired(token);
    }

    private boolean isTokenExpired(String token) {
        Date expiration = extractExpiration(token);
        return expiration == null || expiration.before(new Date());
    }

    private JWTClaimsSet extractAllClaims(String token) {
        try {
            SignedJWT signedJWT = SignedJWT.parse(token);
            JWSAlgorithm expectedAlg = isHmacMode() ? JWSAlgorithm.HS256 : JWSAlgorithm.RS256;

            if (!expectedAlg.equals(signedJWT.getHeader().getAlgorithm())) {
                throw new InvalidJwtTokenException("Unsupported or mismatched JWT algorithm");
            }

            ConfigurableJWTProcessor<SecurityContext> jwtProcessor = buildJwtProcessor(expectedAlg);
            return jwtProcessor.process(signedJWT, null);
        } catch (ParseException e) {
            throw new InvalidJwtTokenException("Malformed JWT token", e);
        } catch (BadJWTException e) {
            if (e.getMessage() != null && e.getMessage().toLowerCase().contains("expired")) {
                throw new JwtTokenExpiredException("The JWT token has expired");
            }
            throw new InvalidJwtTokenException("Invalid JWT claims: " + e.getMessage(), e);
        } catch (BadJOSEException e) {
            throw new InvalidJwtTokenException("The JWT signature or key is invalid", e);
        } catch (JOSEException e) {
            throw new InvalidJwtTokenException("Failed to verify JWT token", e);
        }
    }

    private ConfigurableJWTProcessor<SecurityContext> buildJwtProcessor(JWSAlgorithm expectedAlg) {
        ConfigurableJWTProcessor<SecurityContext> jwtProcessor = new DefaultJWTProcessor<>();

        JWKSource<SecurityContext> keySource = isHmacMode()
                ? new ImmutableJWKSet<>(new JWKSet(
                new OctetSequenceKey.Builder(getSignInKeyBytes())
                        .algorithm(JWSAlgorithm.HS256)
                        .build()))
                : jwkService.getPublicJwkSource();

        JWSKeySelector<SecurityContext> keySelector = new JWSVerificationKeySelector<>(expectedAlg, keySource);
        jwtProcessor.setJWSKeySelector(keySelector);

        DefaultJWTClaimsVerifier<SecurityContext> claimsVerifier = new DefaultJWTClaimsVerifier<>(
                audience,
                new JWTClaimsSet.Builder().issuer(issuer).build(),
                Set.of("sub", "iss", "aud", "exp", "iat", "jti")
        );
        claimsVerifier.setMaxClockSkew(5);
        jwtProcessor.setJWTClaimsSetVerifier(claimsVerifier);

        return jwtProcessor;
    }

    private boolean isHmacMode() {
        return "HS256".equalsIgnoreCase(algorithm);
    }

    private byte[] getSignInKeyBytes() {
        try {
            byte[] decoded = Base64.getDecoder().decode(secretKey);
            if (decoded.length >= 32) {
                return decoded;
            }
        } catch (IllegalArgumentException ignored) {
            // Fall through to raw UTF-8 bytes if secretKey is not Base64-encoded
        }
        return secretKey.getBytes(StandardCharsets.UTF_8);
    }
}

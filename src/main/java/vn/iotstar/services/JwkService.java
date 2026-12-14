package vn.iotstar.services;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Manages RSA JSON Web Keys (JWK) and exposes a dynamic JWKSet (JWKS) with key rotation support.
 */
@Service
public class JwkService {

    private static final int MAX_RETAINED_KEYS = 5;

    private final AtomicInteger keyVersion = new AtomicInteger(0);
    private final CopyOnWriteArrayList<RSAKey> keys = new CopyOnWriteArrayList<>();
    private final AtomicReference<RSAKey> currentSigningKey = new AtomicReference<>();

    @PostConstruct
    public void init() {
        rotateKey();
    }

    public synchronized RSAKey rotateKey() {
        String keyId = "key-" + keyVersion.incrementAndGet();
        try {
            RSAKey rsaKey = new RSAKeyGenerator(2048)
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.RS256)
                    .keyID(keyId)
                    .generate();

            keys.add(0, rsaKey);
            while (keys.size() > MAX_RETAINED_KEYS) {
                keys.remove(keys.size() - 1);
            }
            currentSigningKey.set(rsaKey);
            return rsaKey;
        } catch (JOSEException e) {
            throw new IllegalStateException("Failed to generate RSA JWK for Nimbus JOSE+JWT", e);
        }
    }

    public RSAKey getCurrentSigningKey() {
        RSAKey key = currentSigningKey.get();
        if (key == null) {
            return rotateKey();
        }
        return key;
    }

    public JWKSet getPublicJwkSet() {
        List<com.nimbusds.jose.jwk.JWK> publicKeys = keys.stream()
                .<com.nimbusds.jose.jwk.JWK>map(RSAKey::toPublicJWK)
                .toList();
        return new JWKSet(publicKeys);
    }

    public JWKSource<SecurityContext> getPublicJwkSource() {
        return (JWKSelector jwkSelector, SecurityContext context) ->
                jwkSelector.select(getPublicJwkSet());
    }

    public int getActiveKeyCount() {
        return keys.size();
    }
}

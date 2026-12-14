package vn.iotstar.controllers;

import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import vn.iotstar.services.JwkService;

import java.util.Map;

/**
 * Exposes the JSON Web Key Set (JWKS) public keys endpoint as specified by RFC 7517.
 */
@RestController
public class JwksController {

    private final JwkService jwkService;

    public JwksController(JwkService jwkService) {
        this.jwkService = jwkService;
    }

    @GetMapping(value = "/.well-known/jwks.json", produces = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, Object> getJwks() {
        return jwkService.getPublicJwkSet().toJSONObject();
    }
}

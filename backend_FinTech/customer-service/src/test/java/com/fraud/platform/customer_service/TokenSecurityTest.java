package com.fraud.platform.customer_service;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Tests of the REAL token validation (signature, algorithm, issuer, audience, expiry, role, key id).
 * Unlike the other API tests, the JwtDecoder is not mocked here: the service is started with a public key
 * generated for this test, so the repository does not need any key file (*.pem files are never committed).
 */
@SpringBootTest(properties = {"DB_PASSWORD=unused", "outbox.relay.enabled=false"})
@AutoConfigureMockMvc
@Import(TestcontainersConfig.class)
class TokenSecurityTest {

    private static final String URL = "/api/v1/customers";
    private static final RSAKey TRUSTED = generate("k1");

    @Autowired MockMvc mvc;

    private static RSAKey generate(String kid) {
        try {
            return new RSAKeyGenerator(2048).keyID(kid).generate();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @DynamicPropertySource
    static void trustedPublicKey(DynamicPropertyRegistry registry) throws Exception {
        String pem = "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                        .encodeToString(TRUSTED.toRSAPublicKey().getEncoded())
                + "\n-----END PUBLIC KEY-----\n";
        Path file = Files.createTempFile("customer-test-k1", ".pem");
        file.toFile().deleteOnExit();
        Files.writeString(file, pem);
        registry.add("auth.jwt.public-key-path", file::toString);
    }

    private static JWTClaimsSet.Builder claims() {
        return new JWTClaimsSet.Builder()
                .issuer("fraud-auth")
                .audience("fraud-platform")
                .subject("1")
                .claim("role", "ADMIN")
                .claim("email", "attaquant@evil.test")
                .issueTime(new Date())
                .expirationTime(Date.from(Instant.now().plusSeconds(600)))
                .jwtID(UUID.randomUUID().toString());
    }

    private static String sign(RSAKey key, String kid, JWTClaimsSet claims) throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(kid).build(), claims);
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }

    private int statusOf(String token) throws Exception {
        return mvc.perform(get(URL).header("Authorization", "Bearer " + token)).andReturn().getResponse().getStatus();
    }

    @Test
    void a_valid_token_is_accepted() throws Exception {
        mvc.perform(get(URL).header("Authorization", "Bearer " + sign(TRUSTED, "k1", claims().build())))
                .andExpect(status().isOk());
    }

    @Test
    void token_signed_with_the_attackers_own_key_is_rejected() throws Exception {
        // everything is "correct" (iss, aud, role ADMIN, kid k1) EXCEPT the key that signs
        RSAKey attacker = new RSAKeyGenerator(2048).keyID("k1").generate();
        mvc.perform(get(URL).header("Authorization", "Bearer " + sign(attacker, "k1", claims().build())))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void unsigned_token_with_alg_none_is_rejected() throws Exception {
        String unsigned = new PlainJWT(claims().build()).serialize();   // "alg": "none"
        mvc.perform(get(URL).header("Authorization", "Bearer " + unsigned))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void garbage_bearer_value_is_rejected() throws Exception {
        mvc.perform(get(URL).header("Authorization", "Bearer pas.un.jeton"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void expired_token_is_rejected() throws Exception {
        var expired = claims().expirationTime(Date.from(Instant.now().minusSeconds(3600))).build();
        org.junit.jupiter.api.Assertions.assertEquals(401, statusOf(sign(TRUSTED, "k1", expired)));
    }

    @Test
    void token_for_another_audience_or_issuer_is_rejected() throws Exception {
        org.junit.jupiter.api.Assertions.assertEquals(401,
                statusOf(sign(TRUSTED, "k1", claims().audience("another-app").build())));
        org.junit.jupiter.api.Assertions.assertEquals(401,
                statusOf(sign(TRUSTED, "k1", claims().issuer("evil-issuer").build())));
    }

    @Test
    void token_with_an_unknown_role_or_another_key_id_is_rejected() throws Exception {
        org.junit.jupiter.api.Assertions.assertEquals(401,
                statusOf(sign(TRUSTED, "k1", claims().claim("role", "ROOT").build())));
        org.junit.jupiter.api.Assertions.assertEquals(401,
                statusOf(sign(TRUSTED, "k9", claims().build())));
    }

    @Test
    void health_probe_is_public_but_other_actuator_endpoints_are_not() throws Exception {
        mvc.perform(get("/actuator/health/liveness")).andExpect(status().isOk());
        mvc.perform(get("/actuator/env")).andExpect(status().isUnauthorized());
    }
}

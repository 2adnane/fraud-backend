package ma.antifraud.transaction.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;

/** The JWT decoder is the front door of every consumer service: it must accept only what the auth service signed. */
class JwtConfigurationTest {
    static KeyPair trusted;
    static KeyPair attacker;

    @TempDir Path dir;

    @BeforeAll
    static void generateKeys() throws Exception {
        trusted = rsa(2048);
        attacker = rsa(2048);
    }

    static KeyPair rsa(int bits) throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(bits);
        return generator.generateKeyPair();
    }

    static void writePem(Path file, KeyPair pair) throws IOException {
        String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8))
            .encodeToString(pair.getPublic().getEncoded());
        Files.writeString(file, "-----BEGIN PUBLIC KEY-----\n" + body + "\n-----END PUBLIC KEY-----\n");
    }

    static JWTClaimsSet.Builder claims() {
        return new JWTClaimsSet.Builder().issuer("fraud-auth").audience("fraud-platform").subject("1")
            .claim("role", "ADMIN").issueTime(new Date()).expirationTime(Date.from(Instant.now().plusSeconds(600)));
    }

    static String token(PrivateKey key, String kid, JWTClaimsSet claims) throws Exception {
        var header = new JWSHeader.Builder(JWSAlgorithm.RS256);
        if (kid != null) header.keyID(kid);
        var jwt = new SignedJWT(header.build(), claims);
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }

    JwtDecoder decoder() throws Exception {
        writePem(dir.resolve("k1.pem"), trusted);
        return new JwtConfiguration().jwtDecoder(dir.toString(), "fraud-auth", "fraud-platform");
    }

    @Test
    void acceptsATokenSignedByTheTrustedKey() throws Exception {
        var jwt = decoder().decode(token(trusted.getPrivate(), "k1", claims().build()));
        assertThat(jwt.getSubject()).isEqualTo("1");
        assertThat(jwt.<String>getClaim("role")).isEqualTo("ADMIN");
    }

    @Test
    void rejectsATokenSignedByAnotherKey() throws Exception {
        var decoder = decoder();
        assertThatThrownBy(() -> decoder.decode(token(attacker.getPrivate(), "k1", claims().build())))
            .isInstanceOf(JwtException.class);
    }

    @Test
    void rejectsAnUnknownOrMissingKeyId() throws Exception {
        var decoder = decoder();
        assertThatThrownBy(() -> decoder.decode(token(trusted.getPrivate(), "k2", claims().build())))
            .isInstanceOf(BadJwtException.class);
        assertThatThrownBy(() -> decoder.decode(token(trusted.getPrivate(), null, claims().build())))
            .isInstanceOf(BadJwtException.class);
    }

    @Test
    void rejectsUnsignedAndSymmetricAlgorithms() throws Exception {
        var decoder = decoder();

        String unsigned = new PlainJWT(claims().build()).serialize();
        assertThatThrownBy(() -> decoder.decode(unsigned)).isInstanceOf(BadJwtException.class);

        // Algorithm confusion: an HS256 token using some secret, with a kid that exists.
        byte[] secret = new byte[32];
        new SecureRandom().nextBytes(secret);
        var hs = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).keyID("k1").build(), claims().build());
        hs.sign(new MACSigner(secret));
        assertThatThrownBy(() -> decoder.decode(hs.serialize())).isInstanceOf(BadJwtException.class);
    }

    @Test
    void rejectsGarbage() throws Exception {
        var decoder = decoder();
        for (String garbage : new String[] {"", "garbage", "a.b.c", "Bearer abc"}) {
            assertThatThrownBy(() -> decoder.decode(garbage)).as(garbage).isInstanceOf(BadJwtException.class);
        }
    }

    @Test
    void rejectsTokensWithBadClaims() throws Exception {
        var decoder = decoder();
        var key = trusted.getPrivate();
        var cases = new LinkedHashMap<String, JWTClaimsSet>();
        cases.put("expired", claims().expirationTime(Date.from(Instant.now().minusSeconds(3600))).build());
        cases.put("no expiry", new JWTClaimsSet.Builder().issuer("fraud-auth").audience("fraud-platform")
            .subject("1").claim("role", "ADMIN").build());
        cases.put("wrong audience", claims().audience("another-platform").build());
        cases.put("wrong issuer", claims().issuer("someone-else").build());
        cases.put("unknown role", claims().claim("role", "GUEST").build());
        cases.put("no role", new JWTClaimsSet.Builder().issuer("fraud-auth").audience("fraud-platform")
            .subject("1").expirationTime(Date.from(Instant.now().plusSeconds(600))).build());
        cases.put("no subject", new JWTClaimsSet.Builder().issuer("fraud-auth").audience("fraud-platform")
            .claim("role", "ADMIN").expirationTime(Date.from(Instant.now().plusSeconds(600))).build());
        cases.put("blank subject", claims().subject(" ").build());
        for (var entry : cases.entrySet()) {
            String signed = token(key, "k1", entry.getValue());
            assertThatThrownBy(() -> decoder.decode(signed)).as(entry.getKey()).isInstanceOf(JwtException.class);
        }
    }

    @Test
    void acceptsEveryKnownRole() throws Exception {
        var decoder = decoder();
        for (String role : new String[] {"SYSTEM", "SERVICE", "ANALYST", "ADMIN"}) {
            var jwt = decoder.decode(token(trusted.getPrivate(), "k1", claims().claim("role", role).build()));
            assertThat(jwt.<String>getClaim("role")).isEqualTo(role);
        }
    }

    @Test
    void selectsTheVerificationKeyByKeyId() throws Exception {
        writePem(dir.resolve("k1.pem"), trusted);
        writePem(dir.resolve("k2.pem"), attacker);
        Files.writeString(dir.resolve("notes.txt"), "not a key, must be ignored");
        var decoder = new JwtConfiguration().jwtDecoder(dir.toString(), "fraud-auth", "fraud-platform");

        assertThat(decoder.decode(token(attacker.getPrivate(), "k2", claims().build())).getSubject()).isEqualTo("1");
        assertThat(decoder.decode(token(trusted.getPrivate(), "k1", claims().build())).getSubject()).isEqualTo("1");
        // a token signed with k1's key but claiming k2 must fail
        assertThatThrownBy(() -> decoder.decode(token(trusted.getPrivate(), "k2", claims().build())))
            .isInstanceOf(JwtException.class);
    }

    @Test
    void refusesToStartWithoutAnyKeyInAConfiguredDirectory() {
        assertThatThrownBy(() -> new JwtConfiguration().jwtDecoder(dir.toString(), "fraud-auth", "fraud-platform"))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("No JWT public keys");
    }

    @Test
    void refusesAWeakRsaKey() throws Exception {
        writePem(dir.resolve("weak.pem"), rsa(1024));
        assertThatThrownBy(() -> new JwtConfiguration().jwtDecoder(dir.toString(), "fraud-auth", "fraud-platform"))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("too small");
    }

    @Test
    void withoutAConfiguredDirectoryEveryBusinessTokenIsRejected() throws Exception {
        var decoder = new JwtConfiguration().jwtDecoder("", "fraud-auth", "fraud-platform");
        assertThatThrownBy(() -> decoder.decode(token(trusted.getPrivate(), "k1", claims().build())))
            .isInstanceOf(BadJwtException.class);
    }

    @Test
    void turnsTheRoleClaimIntoASpringAuthority() {
        var jwt = Jwt.withTokenValue("t").header("alg", "RS256").subject("1").claim("role", "ANALYST").build();
        var authentication = new JwtConfiguration().jwtAuthenticationConverter().convert(jwt);
        // Spring Security 7 also adds its own FACTOR_BEARER marker, so check the roles only.
        assertThat(authentication.getAuthorities()).extracting(Object::toString)
            .filteredOn(authority -> authority.startsWith("ROLE_"))
            .containsExactly("ROLE_ANALYST");
    }
}

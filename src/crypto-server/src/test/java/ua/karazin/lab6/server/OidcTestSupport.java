package ua.karazin.lab6.server;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jwt.*;
import com.sun.net.httpserver.HttpServer;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import java.net.InetSocketAddress;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.time.Instant;
import java.util.*;

class OidcTestSupport {
    static final RSAKey KEY;
    static final HttpServer JWKS;
    static final String ISSUER = "https://issuer.test/realms/oidc-lab";
    static {
        try {
            var generator = KeyPairGenerator.getInstance("RSA"); generator.initialize(2048);
            var pair = generator.generateKeyPair();
            KEY = new RSAKey.Builder((RSAPublicKey) pair.getPublic())
                    .privateKey((RSAPrivateKey) pair.getPrivate()).keyID("test").build();
            JWKS = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            JWKS.createContext("/jwks", exchange -> {
                byte[] body = new JWKSet(KEY.toPublicJWK()).toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                try (var out = exchange.getResponseBody()) { out.write(body); }
            });
            JWKS.start();
        } catch (Exception e) { throw new ExceptionInInitializerError(e); }
    }
    @DynamicPropertySource static void oidc(DynamicPropertyRegistry properties) {
        properties.add("lab.oidc.issuer", () -> ISSUER);
        properties.add("lab.oidc.jwks", () -> "http://127.0.0.1:" + JWKS.getAddress().getPort() + "/jwks");
    }
    static String token(String issuer, String audience, String type, Instant expires) throws Exception {
        var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("test").build(),
                new JWTClaimsSet.Builder().issuer(issuer).audience(audience).subject("test-user")
                        .claim("typ", type).issueTime(Date.from(Instant.now().minusSeconds(1)))
                        .expirationTime(Date.from(expires)).build());
        jwt.sign(new RSASSASigner(KEY)); return jwt.serialize();
    }
    static String accessToken() throws Exception { return token(ISSUER, "lab-api", "Bearer", Instant.now().plusSeconds(300)); }
}

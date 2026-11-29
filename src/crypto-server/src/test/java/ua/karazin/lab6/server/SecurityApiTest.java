package ua.karazin.lab6.server;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import java.net.URI;
import java.net.http.*;
import java.time.Instant;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(classes=com.networks.lab5.Lab5Application.class, webEnvironment=SpringBootTest.WebEnvironment.RANDOM_PORT)
class SecurityApiTest extends OidcTestSupport {
    @LocalServerPort int port;
    final HttpClient http = HttpClient.newHttpClient();
    HttpResponse<String> call(String method, String path, String token) throws Exception {
        var b = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path));
        if (token != null) b.header("Authorization", "Bearer " + token);
        return http.send(b.method(method, HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
    }
    @Test void allApplicationRoutesRejectMissingAndInvalidTokensBeforeRequestValidation() throws Exception {
        for (var route : List.of("GET /api/sessions", "POST /api/sessions", "POST /api/messages",
                "POST /api/crypto-keys/generate/rsa-keys", "GET /api/crypto-keys/rsa-public-key",
                "GET /api/crypto-keys/rsa-public-key/1")) {
            var parts = route.split(" ");
            assertEquals(401, call(parts[0], parts[1], null).statusCode(), route);
            assertEquals(401, call(parts[0], parts[1], "invalid").statusCode(), route);
        }
    }
    @Test void rejectsIdTokenWrongIssuerWrongAudienceAndExpiredAccessToken() throws Exception {
        for (var value : List.of(token(ISSUER,"lab-spa","ID",Instant.now().plusSeconds(60)),
                token("https://other.test","lab-api","Bearer",Instant.now().plusSeconds(60)),
                token(ISSUER,"other-api","Bearer",Instant.now().plusSeconds(60)),
                token(ISSUER,"lab-api","Bearer",Instant.now().minusSeconds(1)),
                token(ISSUER,"lab-api","ID",Instant.now().plusSeconds(60))))
            assertEquals(401, call("GET", "/api/sessions", value).statusCode());
        String good = accessToken();
        int signature = good.lastIndexOf('.') + 1;
        String tampered = good.substring(0, signature) + (good.charAt(signature)=='A'?'B':'A') + good.substring(signature+1);
        assertEquals(401, call("GET", "/api/sessions", tampered).statusCode());
        assertEquals(200, call("GET", "/api/sessions", good).statusCode());
    }
    @Test void permitsCorsPreflightAndExposesCryptoHeaders() throws Exception {
        var preflight = HttpRequest.newBuilder(URI.create("http://localhost:"+port+"/api/messages"))
                .header("Origin","http://localhost:4200").header("Access-Control-Request-Method","POST")
                .header("Access-Control-Request-Headers","authorization,x-hash,x-session-id,content-type")
                .method("OPTIONS",HttpRequest.BodyPublishers.noBody()).build();
        var result=http.send(preflight,HttpResponse.BodyHandlers.ofString());
        assertEquals(200,result.statusCode());
        assertEquals("http://localhost:4200",result.headers().firstValue("access-control-allow-origin").orElseThrow());
        var actual = HttpRequest.newBuilder(URI.create("http://localhost:"+port+"/api/sessions"))
                .header("Origin","http://localhost:4200").header("Authorization","Bearer "+accessToken()).GET().build();
        var response=http.send(actual,HttpResponse.BodyHandlers.ofString());
        assertEquals(200,response.statusCode());
        assertTrue(response.headers().firstValue("access-control-expose-headers").orElseThrow().contains("x-hash"));
    }
}

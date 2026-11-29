package ua.karazin.lab6.server;
import org.junit.jupiter.api.*;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.*;
import org.springframework.beans.factory.annotation.Autowired;
import ua.karazin.lab6.crypto.*;
import java.net.*;
import java.net.http.*;
import java.time.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(classes={com.networks.lab5.Lab5Application.class,Lab7ApiTest.TimeConfig.class},webEnvironment=SpringBootTest.WebEnvironment.RANDOM_PORT)
class Lab7ApiTest extends OidcTestSupport {
    @TestConfiguration static class TimeConfig {
        @Bean @Primary SessionStoreTest.MutableClock testClock() { return new SessionStoreTest.MutableClock(); }
    }
    @LocalServerPort int port;
    @Autowired SessionStoreTest.MutableClock clock;
    final AesService aes=new AesService();
    final HttpClient http=HttpClient.newHttpClient();
    @BeforeEach void resetTime() { clock.now=Instant.parse("2026-11-28T10:00:00Z"); }
    HttpResponse<String> call(String path,String body,String...headers) throws Exception {
        var b=HttpRequest.newBuilder(URI.create("http://localhost:"+port+path)).header("Authorization", "Bearer " + accessToken());
        if(headers.length>0)b.headers(headers);
        if(body==null)b.GET(); else b.header("Content-Type","text/plain").POST(HttpRequest.BodyPublishers.ofString(body));
        return http.send(b.build(),HttpResponse.BodyHandlers.ofString());
    }
    record Session(UUID id,AesKey key) {}
    Session establish() throws Exception {
        var pub=call("/api/crypto-keys/rsa-public-key",null); var id=UUID.randomUUID(); var key=aes.generateSecretKey();
        var result=call("/api/sessions",new RsaService().encrypt(pub.body(),new SessionPayload(id,key).encode()),
                "x-rsa-id",pub.headers().firstValue("x-rsa-id").orElseThrow(),"x-session-id",id.toString());
        assertEquals(200,result.statusCode()); return new Session(id,key);
    }
    @Test void acceptsCorrectHashAndRejectsChangedMissingAndMalformedHashes() throws Exception {
        var s=establish(); String text="Перевірка цілісності 🔐";
        for(String hash:List.of("0".repeat(64),"invalid",HashService.sha256(text+"!"))) {
            var r=call("/api/messages",aes.encrypt(s.key,text),"x-session-id",s.id.toString(),"x-hash",hash);
            assertEquals(400,r.statusCode()); assertTrue(r.body().contains("SHA-256"));
        }
        assertEquals(400,call("/api/messages",aes.encrypt(s.key,text),"x-session-id",s.id.toString()).statusCode());
        var r=call("/api/messages",aes.encrypt(s.key,text),"x-session-id",s.id.toString(),"x-hash",HashService.sha256(text));
        assertEquals(200,r.statusCode());
        assertTrue(HashService.matches(aes.decrypt(s.key,r.body(),AesService.Direction.SERVER),r.headers().firstValue("x-hash").orElseThrow()));
    }
    @Test void interceptorReturns440AndListRetainsExpiredAndActiveSessionsWithoutSecrets() throws Exception {
        var old=establish(); clock.now=clock.now.plusSeconds(60);
        // No x-hash: expiration is checked before the controller resolves other arguments.
        assertEquals(440,call("/api/messages","abc","x-session-id",old.id.toString()).statusCode());
        var fresh=establish(); var r=call("/api/sessions",null);
        assertEquals(200,r.statusCode());
        assertTrue(r.body().contains("\"id\":\""+old.id+"\",\"valid\":false"),r.body());
        assertTrue(r.body().contains("\"id\":\""+fresh.id+"\",\"valid\":true"),r.body());
        assertTrue(r.body().contains("2026-11-28T10:01:00Z"));
        assertFalse(r.body().contains("key")); assertFalse(r.body().contains("receivedNonces"));
    }
    @Test void listingAloneRefreshesExpirationState() throws Exception {
        var s=establish(); clock.now=clock.now.plusSeconds(61);
        var r=call("/api/sessions",null);
        assertTrue(r.body().contains("\"id\":\""+s.id+"\",\"valid\":false"));
    }
}

package ua.karazin.lab6.server;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import ua.karazin.lab6.crypto.*;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(classes=com.networks.lab5.Lab5Application.class, webEnvironment=SpringBootTest.WebEnvironment.RANDOM_PORT)
class ApiTest extends OidcTestSupport {
    @LocalServerPort int port;
    @Autowired KeyStore keys;
    final HttpClient http=HttpClient.newHttpClient(); final AesService aes=new AesService(); final RsaService rsa=new RsaService();
    HttpResponse<String> call(String method,String path,String body,String...headers) throws Exception {
        var b=HttpRequest.newBuilder(URI.create("http://localhost:"+port+path)).header("Authorization", "Bearer " + accessToken());
        for(int i=0;i<headers.length;i+=2)b.header(headers[i],headers[i+1]);
        if(method.equals("GET")) b.GET(); else b.header("Content-Type","text/plain;charset=UTF-8").POST(HttpRequest.BodyPublishers.ofString(body,StandardCharsets.UTF_8));
        return http.send(b.build(),HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }
    record Established(UUID id,AesKey key,String encrypted,String rsaId) {}
    Established establish() throws Exception {
        var pub=call("GET","/api/crypto-keys/rsa-public-key",""); assertEquals(200,pub.statusCode());
        String rsaId=pub.headers().firstValue("x-rsa-id").orElseThrow();
        var id=UUID.randomUUID(); var key=aes.generateSecretKey();
        String encrypted=rsa.encrypt(pub.body(),new SessionPayload(id,key).encode());
        assertEquals(200,call("POST","/api/sessions",encrypted,"x-rsa-id",rsaId,"x-session-id",id.toString()).statusCode());
        return new Established(id,key,encrypted,rsaId);
    }
    @Test void startupPoolContainsTenKeysAndRandomEndpointReturnsMatchingId() throws Exception {
        assertTrue(keys.size()>=10);
        for(int i=1;i<=10;i++) assertNotNull(keys.get(i));
        for(int i=0;i<12;i++) {
            var r=call("GET","/api/crypto-keys/rsa-public-key",""); String id=r.headers().firstValue("x-rsa-id").orElseThrow();
            assertEquals(call("GET","/api/crypto-keys/rsa-public-key/"+id,"").body(),r.body());
        }
    }
    @Test void generateAndLookup() throws Exception {
        var r=call("POST","/api/crypto-keys/generate/rsa-keys",""); assertEquals(200,r.statusCode());
        int id=Integer.parseInt(r.body()); var key=call("GET","/api/crypto-keys/rsa-public-key/"+id,"");
        assertEquals(200,key.statusCode()); assertEquals(rsa.publicKeyBase64(keys.get(id)),key.body());
        assertFalse(key.body().contains("PRIVATE"));
    }
    @Test void missingKeyReturns404() throws Exception { assertEquals(404,call("GET","/api/crypto-keys/rsa-public-key/999999","").statusCode()); }
    @Test void encryptedRoundTripAndMultipleMessagesInOneSession() throws Exception {
        var s=establish();
        for(String text:List.of("Привіт, сервере! 🔐","Друге повідомлення")) {
            String body=aes.encrypt(s.key,text); assertFalse(body.contains(text));
            var r=call("POST","/api/messages",body,"x-session-id",s.id.toString(),"x-hash",HashService.sha256(text)); assertEquals(200,r.statusCode());
            assertFalse(r.body().contains(text)); assertEquals(s.id.toString(),r.headers().firstValue("x-session-id").orElseThrow());
            String reply=aes.decrypt(s.key,r.body(),AesService.Direction.SERVER);
            assertTrue(reply.startsWith("Original text: "+text+" | Received: ")); java.time.Instant.parse(reply.split("Received: ")[1]);
        }
    }
    @Test void unknownSessionIs404() throws Exception { assertEquals(404,call("POST","/api/messages","abc","x-session-id",UUID.randomUUID().toString()).statusCode()); }
    @Test void malformedHeadersAre400() throws Exception {
        assertEquals(400,call("POST","/api/messages","abc").statusCode());
        assertEquals(400,call("POST","/api/messages","abc","x-session-id","not-uuid").statusCode());
        assertEquals(400,call("GET","/api/crypto-keys/rsa-public-key/no-number","").statusCode());
    }
    @Test void invalidSessionCipherAndUnknownRsa() throws Exception {
        String id=UUID.randomUUID().toString();
        assertEquals(400,call("POST","/api/sessions","%%%","x-rsa-id","1","x-session-id",id).statusCode());
        assertEquals(404,call("POST","/api/sessions","abc","x-rsa-id","999999","x-session-id",id).statusCode());
    }
    @Test void duplicateSessionCannotResetNonceCounters() throws Exception {
        var s=establish(); assertEquals(400,call("POST","/api/sessions",s.encrypted,"x-rsa-id",s.rsaId,"x-session-id",s.id.toString()).statusCode());
    }
    @Test void sessionHeaderMustMatchEncryptedUuid() throws Exception {
        var pub=call("GET","/api/crypto-keys/rsa-public-key","");
        String encrypted=rsa.encrypt(pub.body(),new SessionPayload(UUID.randomUUID(),aes.generateSecretKey()).encode());
        assertEquals(400,call("POST","/api/sessions",encrypted,"x-rsa-id",pub.headers().firstValue("x-rsa-id").orElseThrow(),"x-session-id",UUID.randomUUID().toString()).statusCode());
    }
    @Test void corruptCiphertextAndReflectionAre400() throws Exception {
        var s=establish();
        for(String body:List.of("%%%","YWJj",aes.encrypt(s.key,"reflected",AesService.Direction.SERVER)))
            assertEquals(400,call("POST","/api/messages",body,"x-session-id",s.id.toString(),"x-hash",HashService.sha256("invalid")).statusCode());
        byte[] body=Base64.getDecoder().decode(aes.encrypt(s.key,"tamper")); body[body.length-1]^=1;
        assertEquals(400,call("POST","/api/messages",Base64.getEncoder().encodeToString(body),"x-session-id",s.id.toString(),"x-hash",HashService.sha256("tamper")).statusCode());
    }
    @Test void replayIs400() throws Exception {
        var s=establish(); String body=aes.encrypt(s.key,"once");
        assertEquals(200,call("POST","/api/messages",body,"x-session-id",s.id.toString(),"x-hash",HashService.sha256("once")).statusCode());
        assertEquals(400,call("POST","/api/messages",body,"x-session-id",s.id.toString(),"x-hash",HashService.sha256("once")).statusCode());
    }
    @Test void openApiAndSwaggerAreAvailable() throws Exception {
        var spec=call("GET","/v3/api-docs",""); assertEquals(200,spec.statusCode());
        for(String path:List.of("/api/sessions","/api/messages","/api/crypto-keys/generate/rsa-keys","/api/crypto-keys/rsa-public-key/{id}")) assertTrue(spec.body().contains(path));
        assertTrue(spec.body().contains("x-session-id")); assertEquals(200,call("GET","/swagger-ui/index.html","").statusCode());
    }
}

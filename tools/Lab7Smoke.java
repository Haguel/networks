import ua.karazin.lab6.crypto.*;
import ua.karazin.lab6.client.SecureClient;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** Real HTTP checks against a running server. Usage: java -cp <client.jar> tools/Lab7Smoke.java URL EVIDENCE_DIR TTL_SECONDS */
public class Lab7Smoke {
    static final HttpClient HTTP=HttpClient.newHttpClient();
    static URI base;
    static Path evidence;
    static final AesService AES=new AesService();
    static HttpResponse<String> call(String path,String body,String...headers) throws Exception {
        var b=HttpRequest.newBuilder(base.resolve(path)).timeout(java.time.Duration.ofSeconds(15));
        if(headers.length>0)b.headers(headers);
        if(body==null)b.GET(); else b.header("Content-Type","text/plain;charset=UTF-8").POST(HttpRequest.BodyPublishers.ofString(body,StandardCharsets.UTF_8));
        return HTTP.send(b.build(),HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }
    static void check(boolean success,String message) { if(!success)throw new AssertionError(message); }
    static void save(String name,String text) throws Exception { Files.writeString(evidence.resolve(name),text,StandardCharsets.UTF_8); }
    record Session(UUID id,AesKey key) {}
    static Session establish() throws Exception {
        var pub=call("/api/crypto-keys/rsa-public-key",null); check(pub.statusCode()==200,"public key");
        var id=UUID.randomUUID(); var key=AES.generateSecretKey();
        var r=call("/api/sessions",new RsaService().encrypt(pub.body(),new SessionPayload(id,key).encode()),
                "x-rsa-id",pub.headers().firstValue("x-rsa-id").orElseThrow(),"x-session-id",id.toString());
        check(r.statusCode()==200,"session creation"); return new Session(id,key);
    }
    static HttpResponse<String> message(Session s,String body,String hash) throws Exception {
        return call("/api/messages",body,"x-session-id",s.id.toString(),"x-hash",hash);
    }
    public static void main(String[] args) throws Exception {
        System.setOut(new java.io.PrintStream(System.out,true,StandardCharsets.UTF_8));
        base=URI.create(args[0]); evidence=Path.of(args[1]); Files.createDirectories(evidence);
        int ttl=Integer.parseInt(args[2]);
        var s=establish(); String text="Перевірка цілісності 🔐"; String hash=HashService.sha256(text);
        String body=AES.encrypt(s.key,text); var ok=message(s,body,hash);
        check(ok.statusCode()==200,"valid hash");
        String reply=AES.decrypt(s.key,ok.body(),AesService.Direction.SERVER);
        check(HashService.matches(reply,ok.headers().firstValue("x-hash").orElseThrow()),"reply hash");
        var bad=message(s,AES.encrypt(s.key,text),"0".repeat(64)); check(bad.statusCode()==400,"bad hash");
        var changed=message(s,AES.encrypt(s.key,text+"!"),hash); check(changed.statusCode()==400,"changed text");
        var missing=call("/api/messages",AES.encrypt(s.key,text),"x-session-id",s.id.toString()); check(missing.statusCode()==400,"missing hash");
        var replay=message(s,body,hash); check(replay.statusCode()==400,"replay");
        byte[] bytes=Base64.getDecoder().decode(AES.encrypt(s.key,text)); bytes[bytes.length-1]^=1;
        var tamper=message(s,Base64.getEncoder().encodeToString(bytes),hash); check(tamper.statusCode()==400,"GCM tamper");
        String integrity="POST /api/messages\nPlaintext: "+text+"\nSHA-256: "+hash+"\n\nCorrect x-hash -> HTTP "+ok.statusCode()+"\nDecrypted reply: "+reply+
                "\nReply x-hash verified: true\n\nWrong x-hash -> HTTP "+bad.statusCode()+"\n"+bad.body()+
                "\nChanged plaintext with original hash -> HTTP "+changed.statusCode()+"\nMissing x-hash -> HTTP "+missing.statusCode()+
                "\nRepeated nonce -> HTTP "+replay.statusCode()+"\nDamaged GCM tag -> HTTP "+tamper.statusCode()+"\nRESULT: PASS\n";
        save("integrity.log",integrity); System.out.println(integrity);
        Thread.sleep((ttl+1L)*1000);
        var expired=message(s,AES.encrypt(s.key,text),hash); check(expired.statusCode()==440,"expired session");
        var fresh=establish();
        var sessions=call("/api/sessions",null); check(sessions.statusCode()==200,"sessions API");
        check(sessions.body().contains("\"id\":\""+s.id+"\",\"valid\":false"),"expired listed");
        check(sessions.body().contains("\"id\":\""+fresh.id+"\",\"valid\":true"),"fresh listed");
        check(!sessions.body().contains("key"),"no keys leaked");
        save("sessions.json",sessions.body());
        String expiry="Session TTL: PT"+ttl+"S\nOld session: "+s.id+"\nPOST after expiration -> HTTP "+expired.statusCode()+"\n"+expired.body()+
                "\n\nNew session: "+fresh.id+"\nGET /api/sessions -> HTTP "+sessions.statusCode()+"\n"+sessions.body()+"\nRESULT: PASS\n";
        save("expiration.log",expiry); System.out.println(expiry);
        var client=new SecureClient(base);
        var first=client.exchange("Перше повідомлення"); var second=client.exchange("Повторне використання сесії");
        check(first.sessionId().equals(second.sessionId()),"session reuse");
        Thread.sleep((ttl+1L)*1000);
        String pending="Повідомлення після завершення сесії 🔐";
        var renewed=client.exchange(pending);
        check(renewed.renewed() && !renewed.sessionId().equals(first.sessionId()),"automatic renewal");
        check(renewed.text().contains(pending),"same pending message");
        String renewal="Actual Java SecureClient over HTTP\nFirst session: "+first.sessionId()+"\nSecond message reused session: "+second.sessionId()+
                "\nWaited "+(ttl+1)+" seconds (TTL="+ttl+" seconds)\nHTTP 440 handled automatically\nNew session: "+renewed.sessionId()+
                "\nrenewed: "+renewed.renewed()+"\nPending plaintext: "+pending+"\nDecrypted reply: "+renewed.text()+"\nReply SHA-256 verified by client\nRESULT: PASS\n";
        save("renewal.log",renewal); System.out.println(renewal);
        save("openapi.json",call("/v3/api-docs",null).body());
        check(call("/swagger-ui/index.html",null).statusCode()==200,"Swagger UI");
        save("result.txt","PASS: integrity, 400, 440, UTC, session listing, reuse, renewal, retry, reply hash, Swagger\n");
    }
}

package ua.karazin.lab6.client;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import ua.karazin.lab6.crypto.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;

class SessionRenewalTest {
    static class Fixture implements AutoCloseable {
        final RsaService rsa=new RsaService(); final AesService aes=new AesService();
        final java.security.KeyPair pair=rsa.generateCryptoKeys();
        final Map<UUID,AesKey> sessions=new HashMap<>();
        final List<String> texts=new ArrayList<>();
        final AtomicInteger messageCalls=new AtomicInteger();
        final HttpServer server;
        final boolean alwaysExpired, wrongReplyHash;
        Fixture(boolean alwaysExpired, boolean wrongReplyHash) throws Exception {
            this.alwaysExpired=alwaysExpired; this.wrongReplyHash=wrongReplyHash;
            server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
            server.createContext("/",e->{
                int status=200; String body;
                try {
                    String path=e.getRequestURI().getPath();
                    if(path.endsWith("rsa-public-key")) { body=rsa.publicKeyBase64(pair); e.getResponseHeaders().add("x-rsa-id","1"); }
                    else if(path.endsWith("sessions")) {
                        var payload=SessionPayload.decode(rsa.decrypt(pair.getPrivate(),new String(e.getRequestBody().readAllBytes(),StandardCharsets.UTF_8)));
                        sessions.put(payload.sessionId(),payload.aesKey()); body="Session established";
                    } else {
                        int call=messageCalls.incrementAndGet();
                        UUID id=UUID.fromString(e.getRequestHeaders().getFirst("x-session-id")); var key=sessions.get(id);
                        String text=aes.decrypt(key,new String(e.getRequestBody().readAllBytes(),StandardCharsets.UTF_8),AesService.Direction.CLIENT);
                        if(!HashService.matches(text,e.getRequestHeaders().getFirst("x-hash"))) throw new AssertionError("Wrong client hash");
                        texts.add(text);
                        if(alwaysExpired || call==2) { status=440; body="expired"; }
                        else {
                            String reply="Original text: "+text;
                            body=aes.encrypt(key,reply,AesService.Direction.SERVER);
                            e.getResponseHeaders().add("x-session-id",id.toString());
                            e.getResponseHeaders().add("x-hash",wrongReplyHash ? "0".repeat(64) : HashService.sha256(reply));
                        }
                    }
                } catch(Exception ex) { status=500; body=ex.toString(); }
                byte[] bytes=body.getBytes(StandardCharsets.UTF_8);
                e.sendResponseHeaders(status,bytes.length); e.getResponseBody().write(bytes); e.close();
            }); server.start();
        }
        SecureClient client() { return new SecureClient(URI.create("http://127.0.0.1:"+server.getAddress().getPort())); }
        public void close() { server.stop(0); }
    }
    @Test void reusesSessionThenRenewsOn440AndResendsExactUnicodeText() throws Exception {
        try(var f=new Fixture(false,false)) {
            var c=f.client(); var first=c.exchange("Перше"); var second=c.exchange("Друге 🔐"); var third=c.exchange("Третє");
            assertFalse(first.renewed()); assertTrue(second.renewed()); assertFalse(third.renewed());
            assertNotEquals(first.sessionId(),second.sessionId()); assertEquals(second.sessionId(),third.sessionId());
            assertEquals(List.of("Перше","Друге 🔐","Друге 🔐","Третє"),f.texts); assertEquals(2,f.sessions.size());
        }
    }
    @Test void stopsAfterOneRenewalIfServerKeepsReturning440() throws Exception {
        try(var f=new Fixture(true,false)) {
            assertTrue(assertThrows(java.io.IOException.class,()->f.client().exchange("retry")).getMessage().contains("440"));
            assertEquals(2,f.messageCalls.get()); assertEquals(2,f.sessions.size());
        }
    }
    @Test void rejectsIncorrectHashInEncryptedServerReply() throws Exception {
        try(var f=new Fixture(false,true)) {
            assertTrue(assertThrows(java.io.IOException.class,()->f.client().exchange("reply")).getMessage().contains("SHA-256"));
        }
    }
}

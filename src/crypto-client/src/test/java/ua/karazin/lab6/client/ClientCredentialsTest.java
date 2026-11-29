package ua.karazin.lab6.client;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;

class ClientCredentialsTest {
    static class MutableClock extends Clock {
        Instant now=Instant.parse("2026-11-28T00:00:00Z");
        public Instant instant(){return now;} public ZoneId getZone(){return ZoneOffset.UTC;}
        public Clock withZone(ZoneId zone){return this;}
    }
    @Test void usesBasicClientCredentialsCachesAndRenewsExpiredTokens() throws Exception {
        var calls=new AtomicInteger(); var server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
        server.createContext("/token", e -> {
            assertEquals("Basic bGFiLWNvbnNvbGU6dGVzdC1zZWNyZXQ=",e.getRequestHeaders().getFirst("Authorization"));
            assertEquals("grant_type=client_credentials",new String(e.getRequestBody().readAllBytes(),StandardCharsets.UTF_8));
            String json="{\"access_token\":\"token-"+calls.incrementAndGet()+"\",\"expires_in\":30}";
            byte[] bytes=json.getBytes(StandardCharsets.UTF_8);e.sendResponseHeaders(200,bytes.length);
            try(var out=e.getResponseBody()){out.write(bytes);}
        }); server.start();
        try {
            var clock=new MutableClock(); var client=new ClientCredentials(URI.create("http://127.0.0.1:"+server.getAddress().getPort()+"/token"),"lab-console","test-secret",clock);
            assertEquals("token-1",client.accessToken());assertEquals("token-1",client.accessToken());assertEquals(1,calls.get());
            clock.now=clock.now.plusSeconds(30);assertEquals("token-2",client.accessToken());
            client.invalidate();assertEquals("token-3",client.accessToken());
        } finally {server.stop(0);}
    }
    @Test void invalidClientDoesNotLeakSecretOrTokenResponse() throws Exception {
        var server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
        server.createContext("/token", e -> {byte[] body="{\"error\":\"invalid_client\"}".getBytes(StandardCharsets.UTF_8);e.sendResponseHeaders(401,body.length);try(var out=e.getResponseBody()){out.write(body);}});server.start();
        try {
            var client=new ClientCredentials(URI.create("http://127.0.0.1:"+server.getAddress().getPort()+"/token"),"lab-console","private-secret");
            var error=assertThrows(java.io.IOException.class,client::accessToken);
            assertTrue(error.getMessage().contains("invalid_client"));assertFalse(error.getMessage().contains("private-secret"));
        } finally {server.stop(0);}
    }
}

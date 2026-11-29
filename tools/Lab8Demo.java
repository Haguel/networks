import ua.karazin.lab6.client.*;
import com.fasterxml.jackson.databind.*;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** Live checks only: never reads saved output to simulate execution. */
public class Lab8Demo {
    static final HttpClient HTTP=HttpClient.newHttpClient();
    static final String BASE="http://localhost:8081", TOKEN="http://localhost:8080/realms/oidc-lab/protocol/openid-connect/token";
    static String secret() throws Exception {
        String env=System.getenv("LAB_CONSOLE_CLIENT_SECRET"); if(env!=null)return env;
        for(String line:Files.readAllLines(Path.of(".env")))
            if(line.startsWith("LAB_CONSOLE_CLIENT_SECRET=")) return line.substring(line.indexOf('=')+1);
        throw new IllegalStateException("Set LAB_CONSOLE_CLIENT_SECRET");
    }
    static void require(boolean value,String message){if(!value)throw new IllegalStateException(message);}
    public static void main(String[] args) throws Exception {
        if(args.length>0 && args[0].equals("console")) {
            var process=new ProcessBuilder(Path.of(System.getProperty("java.home"),"bin","java").toString(),"-Dfile.encoding=UTF-8","-jar",
                    "src/crypto-client/target/crypto-client-0.0.1-SNAPSHOT.jar",BASE).inheritIO();
            process.environment().put("LAB_CONSOLE_CLIENT_SECRET",secret());
            System.exit(process.start().waitFor());return;
        }
        System.out.println("LAB 8 | live Keycloak + Web API checks | "+java.time.Instant.now());
        System.out.println("API: "+BASE+" | Keycloak: http://localhost:8080 | crypto session TTL: PT5S");
        System.out.println("\n1. Every application route without Bearer token");
        for(String route:List.of("POST /api/crypto-keys/generate/rsa-keys","GET /api/crypto-keys/rsa-public-key",
                "GET /api/crypto-keys/rsa-public-key/1","POST /api/sessions","POST /api/messages","GET /api/sessions")) {
            var parts=route.split(" ");var r=HTTP.send(HttpRequest.newBuilder(URI.create(BASE+parts[1]))
                    .method(parts[0],HttpRequest.BodyPublishers.noBody()).build(),HttpResponse.BodyHandlers.ofString());
            require(r.statusCode()==401,route+" must reject missing token");System.out.println(route+" -> HTTP "+r.statusCode());
        }
        var bad=HTTP.send(HttpRequest.newBuilder(URI.create(BASE+"/api/sessions")).header("Authorization","Bearer invalid").GET().build(),HttpResponse.BodyHandlers.ofString());
        require(bad.statusCode()==401,"Invalid Bearer must fail");System.out.println("GET /api/sessions, invalid Bearer -> HTTP "+bad.statusCode());
        System.out.println("\n2. OAuth Client Credentials with HTTP Basic (secret and token hidden)");
        var rejected=HTTP.send(HttpRequest.newBuilder(URI.create(TOKEN)).header("Authorization","Basic "+Base64.getEncoder().encodeToString("lab-console:wrong-secret".getBytes(StandardCharsets.UTF_8)))
                .header("Content-Type","application/x-www-form-urlencoded").POST(HttpRequest.BodyPublishers.ofString("grant_type=client_credentials")).build(),HttpResponse.BodyHandlers.ofString());
        require(rejected.statusCode()==401 && (rejected.body().contains("invalid_client") || rejected.body().contains("unauthorized_client")),"Wrong secret must fail");
        System.out.println("POST /token, wrong client_secret -> HTTP "+rejected.statusCode()+" "+rejected.body());
        var oauth=new ClientCredentials(URI.create(TOKEN),"lab-console",secret());String token=oauth.accessToken();
        var claims=new ObjectMapper().readTree(Base64.getUrlDecoder().decode(token.split("\\.")[1]));
        require(claims.get("aud").toString().contains("lab-api"),"Audience is missing");
        System.out.println("POST /token, valid client credentials -> HTTP 200");
        for(String name:List.of("iss","aud","typ","azp","preferred_username"))System.out.println(name+": "+claims.get(name));
        var client=new SecureClient(URI.create(BASE),oauth);
        System.out.println("GET /api/sessions -> HTTP 200 "+client.listSessions());
        System.out.println("\n3. Actual Java crypto-client exchange and automatic session renewal");
        String message="Lab 8: encrypted message with OAuth";
        var first=client.exchange(message);require(!first.renewed(),"First session must be fresh");
        System.out.println("Input: "+message+"\nSession ID: "+first.sessionId()+"\nSHA-256 verified. Reply: "+first.text());
        System.out.println("Waiting 6 seconds for the PT5S crypto session to expire...");Thread.sleep(6000);
        var second=client.exchange(message);require(second.renewed()&&!second.sessionId().equals(first.sessionId()),"Session renewal failed");
        System.out.println("HTTP 440 -> new session -> same plaintext resent -> HTTP 200");
        System.out.println("Session ID: "+second.sessionId()+"\nSHA-256 verified. Reply: "+second.text());
        System.out.println("GET /api/sessions -> HTTP 200 "+client.listSessions());
        System.out.println("ALL LIVE CHECKS PASSED");
    }
}

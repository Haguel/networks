package ua.karazin.lab6.client;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.URI;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.Base64;

/** Tokens and the client secret stay in memory and are never logged. */
public final class ClientCredentials {
    private final URI endpoint;
    private final String clientId, secret;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private final Clock clock;
    private String token;
    private Instant refreshAt = Instant.MIN;
    public ClientCredentials(URI endpoint, String clientId, String secret) {
        this(endpoint, clientId, secret, Clock.systemUTC());
    }
    ClientCredentials(URI endpoint, String clientId, String secret, Clock clock) {
        if (secret == null || secret.isBlank()) throw new IllegalArgumentException("Set LAB_CONSOLE_CLIENT_SECRET");
        if (!"http".equals(endpoint.getScheme()) && !"https".equals(endpoint.getScheme()))
            throw new IllegalArgumentException("Expected HTTP(S) token endpoint");
        this.endpoint=endpoint; this.clientId=clientId; this.secret=secret; this.clock=clock;
    }
    public synchronized String accessToken() throws IOException, InterruptedException {
        if (token != null && clock.instant().isBefore(refreshAt)) return token;
        String credentials = Base64.getEncoder().encodeToString((clientId+":"+secret).getBytes(StandardCharsets.UTF_8));
        var request=HttpRequest.newBuilder(endpoint).timeout(Duration.ofSeconds(15))
                .header("Authorization","Basic "+credentials).header("Content-Type","application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("grant_type=client_credentials")).build();
        var result=http.send(request,HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (result.statusCode()!=200) {
            String reason = "token request failed";
            try {
                String code = new ObjectMapper().readTree(result.body()).path("error").asText();
                if (code.equals("invalid_client") || code.equals("unauthorized_client")) reason = code;
            } catch (IOException ignored) { /* Do not log an untrusted error body. */ }
            throw new IOException("Keycloak HTTP "+result.statusCode()+" "+reason);
        }
        var json=new ObjectMapper().readTree(result.body());
        if (!json.hasNonNull("access_token") || !json.has("expires_in") || json.path("expires_in").asLong() <= 0)
            throw new IOException("Keycloak returned an invalid token response");
        token=json.get("access_token").asText();
        long lifetime=json.get("expires_in").asLong();
        refreshAt=clock.instant().plusSeconds(lifetime-Math.min(10, lifetime/2));
        return token;
    }
    public synchronized void invalidate() { token=null; refreshAt=Instant.MIN; }
}

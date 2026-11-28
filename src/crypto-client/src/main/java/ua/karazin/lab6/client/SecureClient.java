package ua.karazin.lab6.client;
import ua.karazin.lab6.crypto.*;
import java.io.IOException;
import java.net.URI;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.UUID;

public final class SecureClient {
    private final URI base;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private final AesService aes = new AesService();
    public record Reply(UUID sessionId, String text) {}
    public SecureClient(URI base) {
        if (!"http".equals(base.getScheme()) && !"https".equals(base.getScheme())) throw new IllegalArgumentException("Expected HTTP(S) server URL");
        this.base = base;
    }
    private HttpRequest.Builder request(String path) { return HttpRequest.newBuilder(base.resolve(path)).timeout(Duration.ofSeconds(15)); }
    private HttpResponse<String> send(HttpRequest request) throws IOException, InterruptedException {
        var response = http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (response.statusCode() != 200) throw new IOException("HTTP " + response.statusCode() + ": " + response.body());
        return response;
    }
    public Reply exchange(String message) throws IOException, InterruptedException {
        if (message.getBytes(StandardCharsets.UTF_8).length > 65536) throw new IllegalArgumentException("Message exceeds 65536 UTF-8 bytes");
        var publicKey = send(request("/api/crypto-keys/rsa-public-key").GET().build());
        String rsaId = publicKey.headers().firstValue("x-rsa-id").orElseThrow(() -> new IOException("Server omitted x-rsa-id"));
        var id = UUID.randomUUID(); var key = aes.generateSecretKey();
        String sessionBody = new RsaService().encrypt(publicKey.body(), new SessionPayload(id, key).encode());
        send(request("/api/sessions").header("Content-Type","text/plain;charset=UTF-8")
                .header("x-rsa-id",rsaId).header("x-session-id",id.toString())
                .POST(HttpRequest.BodyPublishers.ofString(sessionBody, StandardCharsets.UTF_8)).build());
        String encrypted = aes.encrypt(key, message);
        var response = send(request("/api/messages").header("Content-Type","text/plain;charset=UTF-8")
                .header("x-session-id",id.toString()).POST(HttpRequest.BodyPublishers.ofString(encrypted,StandardCharsets.UTF_8)).build());
        if (!response.headers().firstValue("x-session-id").orElse("").equals(id.toString())) throw new IOException("Wrong response session ID");
        return new Reply(id, aes.decrypt(key,response.body(), AesService.Direction.SERVER));
    }
}

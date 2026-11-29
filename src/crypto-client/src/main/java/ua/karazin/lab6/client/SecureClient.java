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
    private UUID sessionId;
    private AesKey sessionKey;
    private final ClientCredentials credentials;
    public record Reply(UUID sessionId, String text, boolean renewed) {}
    public SecureClient(URI base) {
        this(base, null);
    }
    public SecureClient(URI base, ClientCredentials credentials) {
        if (!"http".equals(base.getScheme()) && !"https".equals(base.getScheme())) throw new IllegalArgumentException("Expected HTTP(S) server URL");
        this.base = base;
        this.credentials = credentials;
    }
    private HttpRequest.Builder request(String path) throws IOException, InterruptedException {
        var builder = HttpRequest.newBuilder(base.resolve(path)).timeout(Duration.ofSeconds(15));
        if (credentials != null) builder.header("Authorization", "Bearer " + credentials.accessToken());
        return builder;
    }
    private static final class HttpFailure extends IOException {
        final int status;
        HttpFailure(int status, String body) { super("HTTP " + status + ": " + body); this.status = status; }
    }
    private HttpResponse<String> send(HttpRequest request) throws IOException, InterruptedException {
        var response = http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (response.statusCode() == 401 && credentials != null) {
            credentials.invalidate();
            var retry = HttpRequest.newBuilder(request, (name, value) -> !name.equalsIgnoreCase("Authorization"))
                    .header("Authorization", "Bearer " + credentials.accessToken()).build();
            response = http.send(retry, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        }
        if (response.statusCode() != 200) throw new HttpFailure(response.statusCode(), response.body());
        return response;
    }
    public String listSessions() throws IOException, InterruptedException {
        return send(request("/api/sessions").GET().build()).body();
    }
    private void establishSession() throws IOException, InterruptedException {
        var publicKey = send(request("/api/crypto-keys/rsa-public-key").GET().build());
        String rsaId = publicKey.headers().firstValue("x-rsa-id").orElseThrow(() -> new IOException("Server omitted x-rsa-id"));
        var id = UUID.randomUUID(); var key = aes.generateSecretKey();
        String sessionBody = new RsaService().encrypt(publicKey.body(), new SessionPayload(id, key).encode());
        send(request("/api/sessions").header("Content-Type","text/plain;charset=UTF-8")
                .header("x-rsa-id",rsaId).header("x-session-id",id.toString())
                .POST(HttpRequest.BodyPublishers.ofString(sessionBody, StandardCharsets.UTF_8)).build());
        sessionId = id;
        sessionKey = key;
    }
    public synchronized Reply exchange(String message) throws IOException, InterruptedException {
        if (message.getBytes(StandardCharsets.UTF_8).length > 65536) throw new IllegalArgumentException("Message exceeds 65536 UTF-8 bytes");
        if (sessionId == null) establishSession();
        for (int attempt = 0; attempt < 2; attempt++) {
            try { return exchangeInSession(message, attempt > 0); }
            catch (HttpFailure e) {
                if (e.status != 440) throw e;
                sessionId = null;
                sessionKey = null;
                if (attempt == 1) throw e;
                establishSession();
            }
        }
        throw new IOException("Session renewal failed");
    }
    private Reply exchangeInSession(String message, boolean renewed) throws IOException, InterruptedException {
        String encrypted = aes.encrypt(sessionKey, message);
        var response = send(request("/api/messages").header("Content-Type","text/plain;charset=UTF-8")
                .header("x-session-id",sessionId.toString()).header("x-hash", HashService.sha256(message))
                .POST(HttpRequest.BodyPublishers.ofString(encrypted,StandardCharsets.UTF_8)).build());
        if (!response.headers().firstValue("x-session-id").orElse("").equals(sessionId.toString())) throw new IOException("Wrong response session ID");
        String reply = aes.decrypt(sessionKey, response.body(), AesService.Direction.SERVER);
        if (!HashService.matches(reply, response.headers().firstValue("x-hash").orElse(null)))
            throw new IOException("Server reply SHA-256 mismatch");
        return new Reply(sessionId, reply, renewed);
    }
}

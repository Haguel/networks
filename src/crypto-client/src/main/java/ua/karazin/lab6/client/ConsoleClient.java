package ua.karazin.lab6.client;
import java.io.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;

public final class ConsoleClient {
    public static void main(String[] args) {
        var out = new PrintWriter(new OutputStreamWriter(System.out, StandardCharsets.UTF_8), true);
        try {
            String secret = System.getenv("LAB_CONSOLE_CLIENT_SECRET");
            var credentials = secret == null ? null : new ClientCredentials(
                    URI.create(System.getenv().getOrDefault("LAB_TOKEN_ENDPOINT", "http://localhost:8080/realms/oidc-lab/protocol/openid-connect/token")),
                    "lab-console", secret);
            var client = new SecureClient(URI.create(args.length == 0 ? "http://localhost:8081" : args[0]), credentials);
            out.println("API: " + (args.length == 0 ? "http://localhost:8081" : args[0]));
            out.println(credentials == null ? "OAuth: not configured (protected API returns 401)" : "OAuth: Client Credentials, lab-console; secrets hidden");
            var reader = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
            out.println("Захищений обмін ЛР8. OAuth, SHA-256, термін дії сесій. /sessions - перелік сесій, /exit - вихід.");
            while (true) {
                out.print("Введіть повідомлення: "); out.flush();
                String message = reader.readLine();
                if (message == null || message.equals("/exit")) break;
                if (message.equals("/sessions")) {
                    try { out.println("GET /api/sessions -> HTTP 200 " + client.listSessions()); }
                    catch (InterruptedException e) { Thread.currentThread().interrupt(); return; }
                    catch (IOException e) { out.println(e.getMessage()); }
                    continue;
                }
                try {
                    var reply = client.exchange(message);
                    if (reply.renewed()) out.println("HTTP 440: сесія прострочена. Створено нову сесію, повідомлення надіслано повторно.");
                    out.println("SHA-256 відповіді перевірено.");
                    out.println("Session ID: " + reply.sessionId()); out.println("Відповідь: " + reply.text());
                } catch (InterruptedException e) { Thread.currentThread().interrupt(); return; }
                catch (IOException | IllegalArgumentException e) { out.println("Помилка обміну: " + e.getMessage()); }
            }
        } catch (IOException | IllegalArgumentException e) { out.println("Помилка клієнта: " + e.getMessage()); }
    }
}

package ua.karazin.lab6.client;
import java.io.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;

public final class ConsoleClient {
    public static void main(String[] args) {
        var out = new PrintWriter(new OutputStreamWriter(System.out, StandardCharsets.UTF_8), true);
        try {
            var client = new SecureClient(URI.create(args.length == 0 ? "http://localhost:8080" : args[0]));
            var reader = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
            out.println("Захищений обмін ЛР6. /exit - вихід.");
            while (true) {
                out.print("Введіть повідомлення: "); out.flush();
                String message = reader.readLine();
                if (message == null || message.equals("/exit")) break;
                try {
                    var reply = client.exchange(message);
                    out.println("Session ID: " + reply.sessionId()); out.println("Відповідь: " + reply.text());
                } catch (InterruptedException e) { Thread.currentThread().interrupt(); return; }
                catch (IOException | IllegalArgumentException e) { out.println("Помилка обміну: " + e.getMessage()); }
            }
        } catch (IOException | IllegalArgumentException e) { out.println("Помилка клієнта: " + e.getMessage()); }
    }
}

package ua.karazin.lab6.client;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import java.net.*;
import java.nio.charset.StandardCharsets;
import static org.junit.jupiter.api.Assertions.*;
class SecureClientTest {
    @Test void handlesHttpErrorsWithoutTryingToDecryptThem() throws Exception {
        var server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
        server.createContext("/",e->{byte[] b="unavailable".getBytes(StandardCharsets.UTF_8); e.sendResponseHeaders(404,b.length); e.getResponseBody().write(b); e.close();}); server.start();
        try { var c=new SecureClient(URI.create("http://127.0.0.1:"+server.getAddress().getPort()));
            var e=assertThrows(java.io.IOException.class,()->c.exchange("text")); assertTrue(e.getMessage().contains("404"));
        } finally {server.stop(0);}
    }
    @Test void rejectsNonHttpUrl() { assertThrows(IllegalArgumentException.class,()->new SecureClient(URI.create("file:///tmp"))); }
    @Test void rejectsTooLargeUtf8MessageBeforeNetworkCall() {
        var c=new SecureClient(URI.create("http://localhost:1")); assertThrows(IllegalArgumentException.class,()->c.exchange("ї".repeat(32769)));
    }
    @Test void handlesUnavailableServer() throws Exception {
        int port; try(var socket=new java.net.ServerSocket(0)) {port=socket.getLocalPort();}
        var c=new SecureClient(URI.create("http://127.0.0.1:"+port)); assertThrows(java.io.IOException.class,()->c.exchange("hello"));
    }
}

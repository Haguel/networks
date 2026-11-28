package ua.karazin.lab6.server;
import org.springframework.stereotype.Service;
import ua.karazin.lab6.crypto.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
@Service
public class SessionStore {
    public static final class Session {
        final AesKey key;
        final Set<String> receivedNonces = ConcurrentHashMap.newKeySet();
        Session(AesKey key) { this.key = key; }
    }
    private final Map<UUID, Session> sessions = new ConcurrentHashMap<>();
    public void add(SessionPayload payload) {
        if (sessions.putIfAbsent(payload.sessionId(), new Session(payload.aesKey())) != null)
            throw new CryptoException("Session ID already exists");
    }
    public Session get(UUID id) { var session = sessions.get(id); if (session == null) throw new NotFoundException("Session not found"); return session; }
}

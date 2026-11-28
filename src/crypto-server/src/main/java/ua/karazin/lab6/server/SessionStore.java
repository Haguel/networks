package ua.karazin.lab6.server;
import org.springframework.stereotype.Service;
import org.springframework.beans.factory.annotation.Value;
import java.time.*;
import ua.karazin.lab6.crypto.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
@Service
public class SessionStore {
    public static final class Session {
        final AesKey key;
        final Instant expiredAt;
        private volatile boolean valid = true;
        final Set<String> receivedNonces = ConcurrentHashMap.newKeySet();
        Session(AesKey key, Instant expiredAt) { this.key = key; this.expiredAt = expiredAt; }
        boolean isValid(Instant now) {
            if (!now.isBefore(expiredAt)) valid = false;
            return valid;
        }
    }
    public record SessionInfo(UUID id, boolean valid, Instant expiredAt) {}
    private final Map<UUID, Session> sessions = new ConcurrentHashMap<>();
    private final Clock clock;
    private final Duration ttl;
    public SessionStore(Clock clock, @Value("${lab.session-ttl:PT1M}") Duration ttl) {
        if (ttl.isNegative() || ttl.isZero()) throw new IllegalArgumentException("Session TTL must be positive");
        this.clock = clock;
        this.ttl = ttl;
    }
    public void add(SessionPayload payload) {
        if (sessions.putIfAbsent(payload.sessionId(), new Session(payload.aesKey(), clock.instant().plus(ttl))) != null)
            throw new CryptoException("Session ID already exists");
    }
    public Session get(UUID id) {
        var session = sessions.get(id);
        if (session == null) throw new NotFoundException("Session not found");
        if (!session.isValid(clock.instant())) throw new SessionExpiredException();
        return session;
    }
    public List<SessionInfo> list() {
        Instant now = clock.instant();
        return sessions.entrySet().stream()
                .map(e -> new SessionInfo(e.getKey(), e.getValue().isValid(now), e.getValue().expiredAt))
                .sorted(Comparator.comparing(SessionInfo::expiredAt).thenComparing(SessionInfo::id)).toList();
    }
}

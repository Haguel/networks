package ua.karazin.lab6.server;
import org.junit.jupiter.api.Test;
import ua.karazin.lab6.crypto.*;
import java.time.*;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;

class SessionStoreTest {
    static class MutableClock extends Clock {
        Instant now=Instant.parse("2026-11-28T10:00:00Z");
        public ZoneId getZone() { return ZoneOffset.UTC; }
        public Clock withZone(ZoneId zone) { return this; }
        public Instant instant() { return now; }
    }
    @Test void expiresAtBoundaryAndKeepsInvalidSessionInList() {
        var clock=new MutableClock(); var store=new SessionStore(clock,Duration.ofMinutes(1));
        var id=UUID.randomUUID(); store.add(new SessionPayload(id,new AesService().generateSecretKey()));
        assertEquals(clock.now.plusSeconds(60),store.list().getFirst().expiredAt());
        clock.now=clock.now.plusSeconds(60).minusNanos(1); assertNotNull(store.get(id));
        clock.now=clock.now.plusNanos(1); assertThrows(SessionExpiredException.class,()->store.get(id));
        assertFalse(store.list().getFirst().valid());
        clock.now=clock.now.minusSeconds(120); assertThrows(SessionExpiredException.class,()->store.get(id));
    }
    @Test void listMarksUntouchedExpiredSessionsInvalid() {
        var clock=new MutableClock(); var store=new SessionStore(clock,Duration.ofSeconds(5));
        store.add(new SessionPayload(UUID.randomUUID(),new AesService().generateSecretKey()));
        clock.now=clock.now.plusSeconds(6);
        assertFalse(store.list().getFirst().valid());
        assertThrows(NotFoundException.class,()->store.get(UUID.randomUUID()));
    }
    @Test void rejectsNonPositiveTtl() {
        assertThrows(IllegalArgumentException.class,()->new SessionStore(Clock.systemUTC(),Duration.ZERO));
        assertThrows(IllegalArgumentException.class,()->new SessionStore(Clock.systemUTC(),Duration.ofSeconds(-1)));
    }
}

package ua.karazin.lab6.server;
import org.springframework.stereotype.Service;
import ua.karazin.lab6.crypto.RsaService;
import java.security.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
@Service
public class KeyStore {
    private final RsaService rsa = new RsaService();
    private final Map<Integer, KeyPair> pairs = new ConcurrentHashMap<>();
    private final AtomicInteger ids = new AtomicInteger();
    private final SecureRandom random = new SecureRandom();
    public KeyStore() { for (int i = 0; i < 10; i++) generate(); }
    public int generate() { var pair = rsa.generateCryptoKeys(); int id = ids.incrementAndGet(); pairs.put(id, pair); return id; }
    public KeyPair get(int id) { var pair = pairs.get(id); if (pair == null) throw new NotFoundException("RSA key pair not found"); return pair; }
    public int randomId() { var available = new ArrayList<>(pairs.keySet()); return available.get(random.nextInt(available.size())); }
    public int size() { return pairs.size(); }
}

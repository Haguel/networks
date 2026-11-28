package ua.karazin.lab6.crypto;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicLong;

/** Session-owned state. Do not reconstruct it to reset counters for the same key. */
public final class AesKey {
    private final byte[] key;
    private final byte[] iv;
    private final AtomicLong clientCounter = new AtomicLong();
    private final AtomicLong serverCounter = new AtomicLong();
    public AesKey(byte[] key, byte[] iv) {
        if (key.length != 32 || iv.length != 12 || (iv[0] & 0x80) != 0)
            throw new CryptoException("Expected AES-256 key and canonical 12-byte IV");
        for (int i = 4; i < 12; i++) if (iv[i] != 0) throw new CryptoException("IV counter must start at zero");
        this.key = key.clone(); this.iv = iv.clone();
    }
    public String keyBase64() { return Base64.getEncoder().encodeToString(key); }
    public String ivBase64() { return Base64.getEncoder().encodeToString(iv); }
    public byte[] ivBytes() { return iv.clone(); }
    public byte[] keyBytes() { return key.clone(); }
    SecretKey secretKey() { return new SecretKeySpec(key, "AES"); }
    long nextCounter(AesService.Direction direction) {
        long value = (direction == AesService.Direction.CLIENT ? clientCounter : serverCounter).getAndIncrement();
        if (value < 0) throw new CryptoException("AES counter exhausted; create a new session");
        return value;
    }
    @Override public String toString() { return "AesKey[redacted]"; }
}

package ua.karazin.lab6.crypto;

import java.nio.ByteBuffer;
import java.util.*;

/** 61 binary bytes -> 84 ASCII Base64 bytes -> RSA-OAEP (limit 190). */
public record SessionPayload(UUID sessionId, AesKey aesKey) {
    public String encode() {
        return Base64.getEncoder().encodeToString(ByteBuffer.allocate(61).put((byte) 1)
                .putLong(sessionId.getMostSignificantBits()).putLong(sessionId.getLeastSignificantBits())
                .put(aesKey.keyBytes()).put(aesKey.ivBytes()).array());
    }
    public static SessionPayload decode(String value) {
        try {
            byte[] bytes = Base64.getDecoder().decode(value);
            if (bytes.length != 61 || bytes[0] != 1) throw new CryptoException("Invalid session payload format");
            var buffer = ByteBuffer.wrap(bytes); buffer.get();
            var id = new UUID(buffer.getLong(), buffer.getLong());
            byte[] key = new byte[32], iv = new byte[12]; buffer.get(key); buffer.get(iv);
            return new SessionPayload(id, new AesKey(key, iv));
        } catch (IllegalArgumentException e) { throw new CryptoException("Invalid session payload", e); }
    }
    @Override public String toString() { return "SessionPayload[sessionId=" + sessionId + ", aesKey=redacted]"; }
}

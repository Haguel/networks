package ua.karazin.lab6.crypto;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;

public final class AesService {
    public enum Direction { CLIENT, SERVER }
    public AesKey generateSecretKey() {
        try {
            var generator = KeyGenerator.getInstance("AES"); generator.init(256);
            byte[] iv = new byte[12]; new SecureRandom().nextBytes(iv);
            iv[0] &= 0x7f; Arrays.fill(iv, 4, 12, (byte) 0);
            return new AesKey(generator.generateKey().getEncoded(), iv);
        } catch (GeneralSecurityException e) { throw new CryptoException("AES key generation failed", e); }
    }
    public String encrypt(AesKey key, String plainText) { return encrypt(key, plainText, Direction.CLIENT); }
    public String encrypt(AesKey key, String plainText, Direction direction) {
        try {
            byte[] nonce = key.ivBytes();
            if (direction == Direction.SERVER) nonce[0] |= (byte) 0x80;
            ByteBuffer.wrap(nonce, 4, 8).putLong(key.nextCounter(direction));
            var cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key.secretKey(), new GCMParameterSpec(128, nonce));
            byte[] encrypted = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(ByteBuffer.allocate(12 + encrypted.length).put(nonce).put(encrypted).array());
        } catch (GeneralSecurityException e) { throw new CryptoException("AES encryption failed", e); }
    }
    public String decrypt(AesKey key, String cipherText) { return decrypt(key, cipherText, null); }
    public String decrypt(AesKey key, String cipherText, Direction expectedDirection) {
        try {
            byte[] input = Base64.getDecoder().decode(cipherText);
            if (input.length < 28) throw new CryptoException("AES ciphertext is too short");
            byte[] prefix = key.ivBytes();
            if ((input[0] & 0x7f) != (prefix[0] & 0x7f)) throw new CryptoException("Wrong nonce prefix");
            for (int i = 1; i < 4; i++) if (input[i] != prefix[i]) throw new CryptoException("Wrong nonce prefix");
            if (expectedDirection != null && ((input[0] & 0x80) != 0) != (expectedDirection == Direction.SERVER))
                throw new CryptoException("Wrong message direction");
            var cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key.secretKey(), new GCMParameterSpec(128, input, 0, 12));
            return new String(cipher.doFinal(input, 12, input.length - 12), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IllegalArgumentException e) { throw new CryptoException("Invalid AES ciphertext or authentication tag", e); }
    }
}

package ua.karazin.lab6.crypto;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.*;
import java.util.Base64;

public final class RsaService {
    public static final int MAX_PLAINTEXT_BYTES = 190; // 2048/8 - 2*SHA256(32) - 2
    private static final OAEPParameterSpec OAEP = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    public KeyPair generateCryptoKeys() {
        try {
            var generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048, new SecureRandom());
            return generator.generateKeyPair();
        } catch (GeneralSecurityException e) { throw new CryptoException("RSA key generation failed", e); }
    }
    public String publicKeyBase64(KeyPair pair) {
        return Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
    }
    public String encrypt(String publicKeyBase64, String plainText) {
        try {
            byte[] input = plainText.getBytes(StandardCharsets.UTF_8);
            if (input.length > MAX_PLAINTEXT_BYTES) throw new CryptoException("RSA plaintext exceeds 190 UTF-8 bytes");
            var key = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(publicKeyBase64)));
            var cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            cipher.init(Cipher.ENCRYPT_MODE, key, OAEP);
            return Base64.getEncoder().encodeToString(cipher.doFinal(input));
        } catch (GeneralSecurityException | IllegalArgumentException e) { throw new CryptoException("Invalid RSA public key or plaintext", e); }
    }
    public String decrypt(PrivateKey privateKey, String cipherText) {
        try {
            var cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            cipher.init(Cipher.DECRYPT_MODE, privateKey, OAEP);
            return new String(cipher.doFinal(Base64.getDecoder().decode(cipherText)), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IllegalArgumentException e) { throw new CryptoException("Invalid RSA ciphertext", e); }
    }
}

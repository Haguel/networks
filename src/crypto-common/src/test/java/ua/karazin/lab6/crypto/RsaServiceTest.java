package ua.karazin.lab6.crypto;
import org.junit.jupiter.api.*;
import static org.junit.jupiter.api.Assertions.*;
class RsaServiceTest {
    final RsaService rsa = new RsaService();
    @Test void roundTripUnicode() {
        var keys=rsa.generateCryptoKeys(); String text="Привіт, сервере! 🔐 日本語";
        assertEquals(text,rsa.decrypt(keys.getPrivate(),rsa.encrypt(rsa.publicKeyBase64(keys),text)));
    }
    @Test void wrongPrivateKeyFails() {
        var keys=rsa.generateCryptoKeys();
        String cipher=rsa.encrypt(rsa.publicKeyBase64(keys),"secret");
        assertThrows(CryptoException.class,()->rsa.decrypt(rsa.generateCryptoKeys().getPrivate(),cipher));
    }
    @Test void malformedCiphertextFails() {
        var keys=rsa.generateCryptoKeys();
        for(String invalid:new String[]{"%%%","","YWJj"}) assertThrows(CryptoException.class,()->rsa.decrypt(keys.getPrivate(),invalid));
    }
    @Test void malformedPublicKeyFails() { assertThrows(CryptoException.class,()->rsa.encrypt("invalid","test")); }
    @Test void oaepBoundaryIsMeasuredInBytes() {
        var keys=rsa.generateCryptoKeys(); String pub=rsa.publicKeyBase64(keys);
        String text="x".repeat(190); assertEquals(text,rsa.decrypt(keys.getPrivate(),rsa.encrypt(pub,text)));
        assertThrows(CryptoException.class,()->rsa.encrypt(pub,"x".repeat(191)));
        assertThrows(CryptoException.class,()->rsa.encrypt(pub,"ї".repeat(96)));
    }
    @Test void compactPayloadFitsOaepAndSurvivesTransfer() {
        var keys=rsa.generateCryptoKeys(); var payload=new SessionPayload(java.util.UUID.randomUUID(),new AesService().generateSecretKey());
        assertEquals(84,payload.encode().length());
        var decoded=SessionPayload.decode(rsa.decrypt(keys.getPrivate(),rsa.encrypt(rsa.publicKeyBase64(keys),payload.encode())));
        assertEquals(payload.sessionId(),decoded.sessionId()); assertEquals(payload.aesKey().keyBase64(),decoded.aesKey().keyBase64());
        assertEquals(payload.aesKey().ivBase64(),decoded.aesKey().ivBase64());
    }
    @Test void malformedSessionPayloadFails() {
        for(String value:new String[]{"%%","","AQ=="}) assertThrows(CryptoException.class,()->SessionPayload.decode(value));
        byte[] bad=new byte[61]; bad[0]=2;
        assertThrows(CryptoException.class,()->SessionPayload.decode(java.util.Base64.getEncoder().encodeToString(bad)));
    }
}

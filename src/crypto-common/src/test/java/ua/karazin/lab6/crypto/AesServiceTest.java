package ua.karazin.lab6.crypto;
import org.junit.jupiter.api.Test;
import java.util.*;
import java.util.stream.IntStream;
import static org.junit.jupiter.api.Assertions.*;
class AesServiceTest {
    final AesService aes=new AesService();
    @Test void roundTripUnicodeAndEmptyAndLongText() {
        var key=aes.generateSecretKey();
        for(String value:List.of("","Привіт 🌍 日本語","a".repeat(65536))) assertEquals(value,aes.decrypt(key,aes.encrypt(key,value)));
    }
    @Test void tamperedTagFails() {
        var key=aes.generateSecretKey(); byte[] input=Base64.getDecoder().decode(aes.encrypt(key,"secret")); input[input.length-1]^=1;
        assertThrows(CryptoException.class,()->aes.decrypt(key,Base64.getEncoder().encodeToString(input)));
    }
    @Test void invalidCiphertextFails() {
        var key=aes.generateSecretKey();
        for(String value:List.of("%%%","","YWJj")) assertThrows(CryptoException.class,()->aes.decrypt(key,value));
    }
    @Test void wrongKeyFails() {
        var key=aes.generateSecretKey(); var wrong=new AesKey(aes.generateSecretKey().keyBytes(),key.ivBytes());
        assertThrows(CryptoException.class,()->aes.decrypt(wrong,aes.encrypt(key,"secret")));
    }
    @Test void clientAndServerUseDistinctNonceSpaces() {
        var key=aes.generateSecretKey(); var serverKey=new AesKey(key.keyBytes(),key.ivBytes());
        String request=aes.encrypt(key,"same"); String reply=aes.encrypt(serverKey,"same",AesService.Direction.SERVER);
        assertNotEquals(request,reply); assertEquals("same",aes.decrypt(key,reply,AesService.Direction.SERVER));
        assertThrows(CryptoException.class,()->aes.decrypt(key,request,AesService.Direction.SERVER));
    }
    @Test void parallelEncryptionHasUniqueNonces() {
        var key=aes.generateSecretKey(); Set<String> nonces=java.util.concurrent.ConcurrentHashMap.newKeySet();
        IntStream.range(0,2000).parallel().forEach(i->{String c=aes.encrypt(key,"x"); nonces.add(c.substring(0,16));});
        assertEquals(2000,nonces.size());
    }
    @Test void keyAndIvAreDefensivelyCopiedAndRedacted() {
        var key=aes.generateSecretKey(); byte[] bytes=key.keyBytes(); bytes[0]^=1;
        assertFalse(Arrays.equals(bytes,key.keyBytes())); assertFalse(key.toString().contains(key.keyBase64()));
        assertThrows(CryptoException.class,()->new AesKey(new byte[16],new byte[12]));
    }
}

package ua.karazin.lab6.crypto;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class HashServiceTest {
    @Test void matchesPublishedSha256Vectors() {
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", HashService.sha256(""));
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", HashService.sha256("abc"));
    }
    @Test void checksExactUnicodePlaintext() {
        String text="Привіт 🔐\nдругий рядок";
        assertTrue(HashService.matches(text, HashService.sha256(text).toUpperCase()));
        assertFalse(HashService.matches(text+" ", HashService.sha256(text)));
        assertFalse(HashService.matches(text, null));
        assertFalse(HashService.matches(text, "x".repeat(64)));
        assertFalse(HashService.matches(text, "00"));
    }
}

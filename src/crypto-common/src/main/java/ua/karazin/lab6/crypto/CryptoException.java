package ua.karazin.lab6.crypto;
public class CryptoException extends IllegalArgumentException {
    public CryptoException(String message) { super(message); }
    public CryptoException(String message, Throwable cause) { super(message, cause); }
}

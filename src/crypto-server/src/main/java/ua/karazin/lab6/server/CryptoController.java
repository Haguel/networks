package ua.karazin.lab6.server;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import ua.karazin.lab6.crypto.*;
import java.time.Instant;
import java.util.*;

@RestController
@RequestMapping("/api")
public class CryptoController {
    private final KeyStore keys;
    private final SessionStore sessions;
    private final RsaService rsa = new RsaService();
    private final AesService aes = new AesService();
    public CryptoController(KeyStore keys, SessionStore sessions) { this.keys = keys; this.sessions = sessions; }

    @Operation(summary="List all active and expired sessions", description="UTC expiration timestamps; no secret keys are exposed. Expired sessions remain in the list with valid=false.")
    @GetMapping("/sessions")
    public List<SessionStore.SessionInfo> listSessions() { return sessions.list(); }

    @Operation(summary="Generate an RSA-2048 pair; return its integer ID", responses={@ApiResponse(responseCode="200",description="Integer ID"),@ApiResponse(responseCode="400",description="Generation failed")})
    @PostMapping("/crypto-keys/generate/rsa-keys")
    public int generate() { return keys.generate(); }

    @Operation(summary="Read X.509 public key as a Base64 text string",responses={@ApiResponse(responseCode="200",description="Base64 public key; x-rsa-id header"),@ApiResponse(responseCode="404",description="Unknown key ID")})
    @GetMapping(value="/crypto-keys/rsa-public-key/{id}", produces="text/plain;charset=UTF-8")
    public ResponseEntity<String> publicKey(@PathVariable int id) {
        return ResponseEntity.ok().header("x-rsa-id", String.valueOf(id)).body(rsa.publicKeyBase64(keys.get(id)));
    }
    @Operation(summary="Get a randomly selected public key from the in-memory pool",description="At startup the pool contains 10 RSA pairs. The x-rsa-id response header identifies the selected pair.")
    @GetMapping(value="/crypto-keys/rsa-public-key", produces="text/plain;charset=UTF-8")
    public ResponseEntity<String> randomKey() { return publicKey(keys.randomId()); }

    @Operation(summary="Establish a session using RSA-OAEP ciphertext",description="Body: Base64 RSA ciphertext. Decrypted text: Base64(version[1] | UUID[16] | AES key[32] | IV[12]); total 61 bytes. x-session-id must match the encrypted UUID.",responses={@ApiResponse(responseCode="200",description="Session acknowledged"),@ApiResponse(responseCode="400",description="Invalid ciphertext, duplicate or mismatched session"),@ApiResponse(responseCode="404",description="Unknown RSA ID")})
    @PostMapping(value="/sessions", consumes="text/plain", produces="text/plain;charset=UTF-8")
    public ResponseEntity<String> session(@RequestHeader("x-rsa-id") int rsaId,
            @RequestHeader("x-session-id") UUID sessionId, @RequestBody String encrypted) {
        if (encrypted.length() > 512) throw new CryptoException("Session body is too large");
        var payload = SessionPayload.decode(rsa.decrypt(keys.get(rsaId).getPrivate(), encrypted));
        if (!payload.sessionId().equals(sessionId)) throw new CryptoException("Session ID does not match encrypted payload");
        sessions.add(payload);
        return ResponseEntity.ok().header("x-session-id", sessionId.toString()).body("Session established");
    }
    @Operation(summary="Exchange encrypted messages and verify SHA-256",description="x-hash: 64 hexadecimal SHA-256 characters of exact UTF-8 plaintext. Body and response: Base64(nonce[12] | ciphertext | GCM tag[16]). Response has x-hash for decrypted reply. Timestamps are UTC.",responses={@ApiResponse(responseCode="200",description="Encrypted server reply; hash verified"),@ApiResponse(responseCode="400",description="Invalid hash, repeated nonce or invalid ciphertext"),@ApiResponse(responseCode="404",description="Unknown session ID"),@ApiResponse(responseCode="440",description="Session expired; establish a new session and resend")})
    @PostMapping(value="/messages", consumes="text/plain", produces="text/plain;charset=UTF-8")
    public ResponseEntity<String> message(@RequestHeader("x-session-id") UUID sessionId,
            @RequestHeader("x-hash") String hash,
            @RequestAttribute("validatedSession") SessionStore.Session session, @RequestBody String encrypted) {
        if (encrypted.length() > 100000) throw new CryptoException("Message body is too large");
        String text = aes.decrypt(session.key, encrypted, AesService.Direction.CLIENT);
        if (!HashService.matches(text, hash)) throw new CryptoException("SHA-256 hash mismatch or invalid x-hash");
        String nonce = Base64.getEncoder().encodeToString(Arrays.copyOf(Base64.getDecoder().decode(encrypted), 12));
        if (!session.receivedNonces.add(nonce)) throw new CryptoException("Repeated message nonce");
        String reply = "Original text: " + text + " | Received: " + Instant.now();
        return ResponseEntity.ok().header("x-session-id", sessionId.toString()).header("x-hash", HashService.sha256(reply))
                .body(aes.encrypt(session.key, reply, AesService.Direction.SERVER));
    }
}

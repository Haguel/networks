package ua.karazin.lab6.server;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.bind.MissingRequestHeaderException;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.http.converter.HttpMessageNotReadableException;
import ua.karazin.lab6.crypto.CryptoException;
import java.util.Map;
@RestControllerAdvice
public class ApiErrors {
    @ExceptionHandler(SessionExpiredException.class)
    public ResponseEntity<Map<String,String>> expired(SessionExpiredException e) { return ResponseEntity.status(440).body(Map.of("error", e.getMessage())); }
    @ExceptionHandler(NotFoundException.class)
    public ResponseEntity<Map<String,String>> notFound(NotFoundException e) { return ResponseEntity.status(404).body(Map.of("error",e.getMessage())); }
    @ExceptionHandler(CryptoException.class)
    public ResponseEntity<Map<String,String>> crypto(CryptoException e) { return ResponseEntity.badRequest().body(Map.of("error",e.getMessage())); }
    @ExceptionHandler({MissingRequestHeaderException.class,MethodArgumentTypeMismatchException.class,HttpMessageNotReadableException.class})
    public ResponseEntity<Map<String,String>> invalid(Exception e) { return ResponseEntity.badRequest().body(Map.of("error","Invalid or missing header/body")); }
}

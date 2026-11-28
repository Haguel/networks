package ua.karazin.lab6.server;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import ua.karazin.lab6.crypto.CryptoException;
import java.time.Clock;
import java.util.UUID;

@Configuration
public class SessionWebConfig implements WebMvcConfigurer {
    private final SessionStore sessions;
    public SessionWebConfig(SessionStore sessions) { this.sessions = sessions; }
    @Bean public static Clock serverClock() { return Clock.systemUTC(); }

    @Override public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(new HandlerInterceptor() {
            @Override public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
                if (!"POST".equals(request.getMethod())) return true;
                UUID id;
                try { id = UUID.fromString(request.getHeader("x-session-id")); }
                catch (IllegalArgumentException | NullPointerException e) {
                    throw new CryptoException("Invalid or missing x-session-id");
                }
                request.setAttribute("validatedSession", sessions.get(id));
                return true;
            }
        }).addPathPatterns("/api/messages");
    }
}

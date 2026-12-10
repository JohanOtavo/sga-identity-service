package edu.sga.identity;

import edu.sga.identity.domain.IdentityException;
import edu.sga.identity.domain.IdentityException.Kind;
import edu.sga.identity.domain.Tokens;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

/**
 * Comprobaciones que dependen del transporte: la cookie de sesion, el origen de una escritura y
 * el token entre servicios. Viven en la capa de presentacion porque solo tienen sentido sobre HTTP.
 */
@Component
public class RequestSecurity {
    public static final String SESSION_COOKIE = "SGA_SESSION";
    private static final int MIN_SERVICE_TOKEN_LENGTH = 32;

    /** Token de sesion en claro que trae la peticion, o cadena vacia si no hay cookie. */
    public String sessionToken(HttpServletRequest request) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) return "";
        for (Cookie cookie : cookies) {
            if (SESSION_COOKIE.equals(cookie.getName())) return cookie.getValue();
        }
        return "";
    }

    public ResponseCookie sessionCookie(String token, Duration maxAge) {
        return ResponseCookie.from(SESSION_COOKIE, token)
                .httpOnly(true)
                .secure("production".equalsIgnoreCase(System.getenv("APP_ENV")))
                .sameSite("Lax").path("/").maxAge(maxAge).build();
    }

    /**
     * Exige que una escritura venga del propio sitio y traiga el token CSRF de la sesion.
     *
     * <p>Se comprueban las dos cosas: el origen descarta formularios de terceros, y el token
     * descarta que baste con conocer la cookie.
     */
    public void verifyCsrf(HttpServletRequest request, String expectedHash) {
        String supplied = header(request, "X-CSRF-Token");
        String origin = request.getHeader("Origin");
        String forwardedHost = first(request.getHeader("X-Forwarded-Host"), request.getHeader("Host"));
        String forwardedProto = first(request.getHeader("X-Forwarded-Proto"), "http");
        String configuredOrigin = System.getenv("APP_PUBLIC_URL");
        boolean sameOrigin = origin != null && forwardedHost != null
                && origin.equals(forwardedProto + "://" + forwardedHost);
        boolean configuredOriginAllowed = origin != null && configuredOrigin != null
                && origin.equals(configuredOrigin.replaceAll("/+$", ""));
        // Una aplicacion nativa no envia Origin; se identifica con una cabecera propia y aun asi
        // debe presentar el token CSRF.
        boolean nativeOrigin = origin == null && "true".equalsIgnoreCase(request.getHeader("X-SGA-Native-Client"));
        if (supplied.isBlank() || (!sameOrigin && !configuredOriginAllowed && !nativeOrigin)
                || !constantTimeEquals(Tokens.sha256(supplied), expectedHash)) {
            throw new IdentityException(Kind.FORBIDDEN, "CSRF_REJECTED", "No fue posible validar el origen de la solicitud.");
        }
    }

    /** Exige el token compartido entre servicios para los endpoints internos. */
    public void requireServiceToken(HttpServletRequest request) {
        String expected = System.getenv("SERVICE_API_TOKEN");
        String supplied = request.getHeader("X-SGA-Service-Token");
        if (expected == null || expected.length() < MIN_SERVICE_TOKEN_LENGTH || supplied == null
                || !constantTimeEquals(expected, supplied)) {
            throw new IdentityException(Kind.UNAUTHENTICATED, "UNAUTHENTICATED", "No tienes acceso a este recurso.");
        }
    }

    private static boolean constantTimeEquals(String left, String right) {
        return MessageDigest.isEqual(left.getBytes(StandardCharsets.UTF_8), right.getBytes(StandardCharsets.UTF_8));
    }

    private static String header(HttpServletRequest request, String name) {
        String value = request.getHeader(name);
        return value == null ? "" : value;
    }

    private static String first(String preferred, String fallback) {
        return preferred == null || preferred.isBlank() ? fallback : preferred.split(",")[0].trim();
    }
}

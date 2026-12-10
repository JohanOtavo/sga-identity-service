package edu.sga.identity;

import edu.sga.identity.domain.IdentityException;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.server.ResponseStatusException;

/** Traduce los errores de negocio a respuestas HTTP con el sobre {code, message} del sistema. */
@RestControllerAdvice
class ApiExceptionHandler {
    private static final Logger log = LoggerFactory.getLogger(ApiExceptionHandler.class);

    /**
     * La capa de negocio nombra la clase de fallo, no un codigo HTTP. La correspondencia vive
     * aqui, que es la unica capa que conoce el protocolo (ADR-005).
     */
    static HttpStatus statusOf(IdentityException.Kind kind) {
        return switch (kind) {
            case VALIDATION -> HttpStatus.BAD_REQUEST;
            case UNAUTHENTICATED -> HttpStatus.UNAUTHORIZED;
            case FORBIDDEN -> HttpStatus.FORBIDDEN;
            case NOT_FOUND -> HttpStatus.NOT_FOUND;
            case CONFLICT -> HttpStatus.CONFLICT;
            case GONE -> HttpStatus.GONE;
            case TOO_MANY_ATTEMPTS -> HttpStatus.TOO_MANY_REQUESTS;
            case UNAVAILABLE -> HttpStatus.SERVICE_UNAVAILABLE;
        };
    }

    @ExceptionHandler(IdentityException.class)
    ResponseEntity<Map<String, String>> domain(IdentityException exception) {
        return ResponseEntity.status(statusOf(exception.kind()))
                .body(Map.of("code", exception.code(), "message", exception.getMessage()));
    }

    @ExceptionHandler(ResponseStatusException.class)
    ResponseEntity<Map<String, String>> responseStatus(ResponseStatusException exception) {
        String reason = exception.getReason() == null ? "REQUEST_FAILED|La solicitud no pudo completarse." : exception.getReason();
        String[] parts = reason.split("\\|", 2);
        return ResponseEntity.status(exception.getStatusCode()).body(Map.of(
                "code", parts[0], "message", parts.length > 1 ? parts[1] : "La solicitud no pudo completarse."));
    }

    @ExceptionHandler(Exception.class)
    ResponseEntity<Map<String, String>> unexpected(Exception exception) {
        log.error("Unhandled identity API error", exception);
        return ResponseEntity.status(HttpStatusCode.valueOf(500)).body(Map.of(
                "code", "INTERNAL_ERROR", "message", "Ocurrió un error interno."));
    }
}

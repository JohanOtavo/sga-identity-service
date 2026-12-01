package edu.sga.identity;

import java.util.Map;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.server.ResponseStatusException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@RestControllerAdvice
class ApiExceptionHandler {
    private static final Logger log = LoggerFactory.getLogger(ApiExceptionHandler.class);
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

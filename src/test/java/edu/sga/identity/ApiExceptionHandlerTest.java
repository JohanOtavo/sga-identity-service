package edu.sga.identity;

import static org.assertj.core.api.Assertions.assertThat;

import edu.sga.identity.domain.IdentityException;
import edu.sga.identity.domain.IdentityException.Kind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/** Correspondencia entre las clases de fallo del negocio y los codigos HTTP. */
class ApiExceptionHandlerTest {
    private final ApiExceptionHandler handler = new ApiExceptionHandler();

    @ParameterizedTest
    @CsvSource({
        "VALIDATION, 400",
        "UNAUTHENTICATED, 401",
        "FORBIDDEN, 403",
        "NOT_FOUND, 404",
        "CONFLICT, 409",
        "GONE, 410",
        "TOO_MANY_ATTEMPTS, 429",
        "UNAVAILABLE, 503"
    })
    @DisplayName("cada clase de fallo se traduce a su codigo HTTP")
    void statusOf_traduceCadaClase(Kind kind, int expected) {
        assertThat(ApiExceptionHandler.statusOf(kind).value()).isEqualTo(expected);
    }

    @Test
    @DisplayName("el error de negocio viaja con su codigo y su mensaje")
    void domain_conservaCodigoYMensaje() {
        var response = handler.domain(new IdentityException(Kind.CONFLICT, "LAST_ADMINISTRATOR", "Debe quedar una."));

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
        assertThat(response.getBody()).containsEntry("code", "LAST_ADMINISTRATOR")
                .containsEntry("message", "Debe quedar una.");
    }

    @Test
    @DisplayName("un ResponseStatusException se parte en codigo y mensaje")
    void responseStatus_separaCodigoYMensaje() {
        var response = handler.responseStatus(
                new ResponseStatusException(HttpStatus.BAD_REQUEST, "VALIDATION_ERROR|Revisa los datos."));

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(response.getBody()).containsEntry("code", "VALIDATION_ERROR")
                .containsEntry("message", "Revisa los datos.");
    }

    @Test
    @DisplayName("un ResponseStatusException sin motivo recibe un mensaje generico")
    void responseStatus_sinMotivo_usaGenerico() {
        var response = handler.responseStatus(new ResponseStatusException(HttpStatus.BAD_GATEWAY));

        assertThat(response.getBody()).containsEntry("code", "REQUEST_FAILED");
    }

    @Test
    @DisplayName("un fallo inesperado responde 500 sin filtrar detalles internos")
    void unexpected_noFiltraDetalles() {
        var response = handler.unexpected(new IllegalStateException("conexion jdbc rota en el host interno"));

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR);
        assertThat(response.getBody()).containsEntry("code", "INTERNAL_ERROR");
        assertThat(response.getBody().get("message")).doesNotContain("jdbc").doesNotContain("host");
    }
}

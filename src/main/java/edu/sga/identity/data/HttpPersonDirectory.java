package edu.sga.identity.data;

import edu.sga.identity.ServiceHttpClient;
import edu.sga.identity.domain.IdentityException;
import edu.sga.identity.domain.IdentityException.Kind;
import edu.sga.identity.domain.PersonDirectory;
import java.util.Map;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClientResponseException;

/** Consulta al servicio de personas. Traduce sus fallos a errores de dominio. */
@Component
public class HttpPersonDirectory implements PersonDirectory {
    private static final int MIN_TOKEN_LENGTH = 32;

    @Override
    public void requireActive(String personId) {
        String serviceUrl = System.getenv("PEOPLE_SERVICE_URL");
        String serviceToken = System.getenv("SERVICE_API_TOKEN");
        if (serviceUrl == null || serviceToken == null || serviceToken.length() < MIN_TOKEN_LENGTH) {
            throw unavailable("El servicio de personas no está configurado.");
        }
        try {
            Map<?, ?> person = ServiceHttpClient.create(serviceUrl).get()
                    .uri("/v1/people/{id}", personId).header("X-SGA-Service-Token", serviceToken)
                    .retrieve().body(Map.class);
            if (person == null || !"ACTIVO".equals(person.get("status"))) {
                throw new IdentityException(Kind.NOT_FOUND, "PERSON_NOT_FOUND", "La persona no existe o está inactiva.");
            }
        } catch (RestClientResponseException exception) {
            if (exception.getStatusCode().value() == 404) {
                throw new IdentityException(Kind.NOT_FOUND, "PERSON_NOT_FOUND", "La persona no existe.");
            }
            throw unavailable("El servicio de personas no está disponible.");
        } catch (IdentityException exception) {
            throw exception;
        } catch (RuntimeException exception) {
            throw unavailable("No fue posible validar la persona.");
        }
    }

    private static IdentityException unavailable(String message) {
        return new IdentityException(Kind.UNAVAILABLE, "PERSON_SERVICE_UNAVAILABLE", message);
    }
}

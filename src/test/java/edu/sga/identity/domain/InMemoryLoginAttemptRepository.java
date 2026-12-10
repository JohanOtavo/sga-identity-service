package edu.sga.identity.domain;

import java.util.ArrayList;
import java.util.List;

/** Intentos fallidos en memoria. Ignora la ventana de tiempo: las pruebas controlan el conteo. */
public class InMemoryLoginAttemptRepository implements LoginAttemptRepository {
    public final List<String> failures = new ArrayList<>();

    @Override
    public int failuresSince(String email, int minutes) {
        return (int) failures.stream().filter(email::equals).count();
    }

    @Override
    public void recordFailure(String email) {
        failures.add(email);
    }

    @Override
    public void clear(String email) {
        failures.removeIf(email::equals);
    }
}

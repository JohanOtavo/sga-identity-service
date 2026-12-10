package edu.sga.identity.domain;

import java.util.List;
import java.util.Map;

/** Roles que reconoce el sistema. */
public final class Roles {
    public static final String ADMINISTRATOR = "ADMINISTRADOR";
    public static final List<Map<String, String>> ALL = List.of(
            Map.of("code", ADMINISTRATOR, "label", "Administrador"),
            Map.of("code", "DOCENTE", "label", "Docente"),
            Map.of("code", "ESTUDIANTE", "label", "Estudiante"));

    private Roles() {}

    public static boolean valid(String role) {
        return ALL.stream().anyMatch(item -> item.get("code").equals(role));
    }
}

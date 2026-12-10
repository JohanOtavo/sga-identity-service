package edu.sga.identity.domain;

import java.util.HashSet;
import java.util.Set;

/** Personas conocidas por el doble: solo las registradas se consideran activas. */
public class StubPersonDirectory implements PersonDirectory {
    public final Set<String> activePeople = new HashSet<>();

    @Override
    public void requireActive(String personId) {
        if (!activePeople.contains(personId)) {
            throw new IdentityException(IdentityException.Kind.NOT_FOUND, "PERSON_NOT_FOUND",
                    "La persona no existe o está inactiva.");
        }
    }
}

package edu.sga.identity.domain;

/**
 * Consulta de personas en el servicio que las gobierna. Es un puerto de salida: la regla "solo se
 * crea cuenta sobre una persona activa" vive aqui, pero el transporte lo decide la capa de datos.
 */
public interface PersonDirectory {
    /** Lanza {@link IdentityException} si la persona no existe, esta inactiva o no se puede consultar. */
    void requireActive(String personId);
}

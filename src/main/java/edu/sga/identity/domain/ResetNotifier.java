package edu.sga.identity.domain;

/** Entrega del enlace de restablecimiento. Puerto de salida: el transporte lo decide la capa de datos. */
public interface ResetNotifier {
    /** El correo institucional es opcional: cada instalacion decide si lo configura. */
    boolean configured();

    void sendResetLink(String recipient, String token, int validityMinutes);
}

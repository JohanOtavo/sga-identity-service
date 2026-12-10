package edu.sga.identity.domain;

/**
 * Contrasena almacenada: el resumen, su salt y el factor de trabajo con el que se derivo.
 *
 * <p>Se separa de {@link Account} para que listar cuentas no arrastre material de credenciales:
 * solo el camino de autenticacion lo pide.
 */
public record Credential(String salt, String hash, int iterations) {}

package edu.sga.identity.domain;

import edu.sga.identity.domain.IdentityException.Kind;
import java.time.OffsetDateTime;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;

/**
 * Restablecimiento de contrasena por autoservicio (ADR-012).
 *
 * <p>La entrega ocurre fuera del hilo de la peticion a proposito. La pantalla responde siempre lo
 * mismo haya o no una cuenta con ese correo (RN-29), pero si el envio ocurriera dentro de la
 * peticion, atender un correo registrado tardaria mucho mas que descartar uno que no existe, y el
 * tiempo de respuesta volveria a delatarlo. Al responder antes de empezar, ambos casos duran igual.
 */
@Service
public class PasswordResetService {
    public static final int MAX_REQUESTS_PER_HOUR = 3;
    public static final int VALIDITY_MINUTES = 30;
    /** Longitudes admisibles del token que llega del enlace, antes de siquiera buscarlo. */
    private static final int MIN_TOKEN_LENGTH = 32;
    private static final int MAX_TOKEN_LENGTH = 128;

    private static final Logger log = LoggerFactory.getLogger(PasswordResetService.class);

    private final AccountRepository accounts;
    private final SessionRepository sessions;
    private final PasswordResetRepository requests;
    private final LoginAttemptRepository attempts;
    private final ResetNotifier notifier;

    public PasswordResetService(AccountRepository accounts, SessionRepository sessions,
            PasswordResetRepository requests, LoginAttemptRepository attempts, ResetNotifier notifier) {
        this.accounts = accounts;
        this.sessions = sessions;
        this.requests = requests;
        this.attempts = attempts;
        this.notifier = notifier;
    }

    /** Valida la forma del correo y exige que el envio este configurado, sin revelar si hay cuenta. */
    public void requestLink(String rawEmail) {
        String email = PasswordPolicy.normalizeEmail(rawEmail);
        if (!PasswordPolicy.validEmail(email)) {
            throw new IdentityException(Kind.VALIDATION, "VALIDATION_ERROR", "Ingresa un correo valido.");
        }
        if (!notifier.configured()) {
            throw new IdentityException(Kind.UNAVAILABLE, "MAIL_NOT_CONFIGURED",
                    "El correo institucional aun no esta configurado. Pide el restablecimiento al administrador.");
        }
        deliver(email);
    }

    /** Se invoca ya respondida la peticion: cualquier fallo solo puede registrarse. */
    @Async
    public void deliver(String email) {
        try {
            Optional<Account> found = accounts.findByEmail(email).filter(Account::active);
            if (found.isEmpty()) return;
            Account account = found.get();
            if (requests.requestsSince(account.id(), 60) >= MAX_REQUESTS_PER_HOUR) {
                log.info("Solicitud de restablecimiento descartada por exceso de intentos en la ultima hora");
                return;
            }
            String token = Tokens.random();
            requests.create(Tokens.sha256(token), account.id(), OffsetDateTime.now().plusMinutes(VALIDITY_MINUTES));
            notifier.sendResetLink(account.email(), token, VALIDITY_MINUTES);
        } catch (RuntimeException exception) {
            log.error("No fue posible atender una solicitud de restablecimiento", exception);
        }
    }

    /** Consume el enlace y fija la contrasena nueva. */
    public void confirm(String token, String newPassword) {
        if (token == null || token.length() < MIN_TOKEN_LENGTH || token.length() > MAX_TOKEN_LENGTH
                || !PasswordPolicy.validPassword(newPassword)) {
            throw new IdentityException(Kind.VALIDATION, "VALIDATION_ERROR",
                    "El enlace o la contrasena no cumplen los requisitos.");
        }
        long accountId = requests.claimAccountOfUsableToken(Tokens.sha256(token))
                .orElseThrow(() -> new IdentityException(Kind.GONE, "RESET_TOKEN_INVALID",
                        "El enlace vencio, ya se uso o no es valido."));
        accounts.replaceCredential(accountId, AuthenticationService.derive(newPassword), true);
        // Cualquier otro enlace pendiente deja de servir y las sesiones abiertas se cierran: si
        // alguien mas conocia la contrasena anterior, pierde el acceso aqui (RN-31).
        requests.markAllPendingAsUsed(accountId);
        sessions.deleteAllOfAccount(accountId);
        // Quien recupera su cuenta no debe quedar fuera por los intentos fallidos de otro.
        accounts.findById(accountId).ifPresent(account -> attempts.clear(account.email()));
    }
}

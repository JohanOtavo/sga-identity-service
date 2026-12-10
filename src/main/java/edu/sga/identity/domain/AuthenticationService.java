package edu.sga.identity.domain;

import edu.sga.identity.domain.IdentityException.Kind;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.Optional;
import org.springframework.stereotype.Service;

/**
 * Reglas de acceso: verificar credenciales, abrir y cerrar sesion, y cambiar contrasenas.
 *
 * <p>No conoce HTTP ni SQL. Recibe los repositorios como interfaces, de modo que una prueba puede
 * ejercitar cada regla con dobles en memoria (RNF-26).
 */
@Service
public class AuthenticationService {
    /** Intentos fallidos admitidos antes de frenar un correo, y ventana en la que se cuentan. */
    public static final int MAX_FAILED_ATTEMPTS = 10;
    public static final int ATTEMPT_WINDOW_MINUTES = 15;
    public static final Duration SESSION_DURATION = Duration.ofMinutes(30);

    private final AccountRepository accounts;
    private final SessionRepository sessions;
    private final LoginAttemptRepository attempts;

    public AuthenticationService(AccountRepository accounts, SessionRepository sessions, LoginAttemptRepository attempts) {
        this.accounts = accounts;
        this.sessions = sessions;
        this.attempts = attempts;
    }

    /**
     * Abre una sesion si las credenciales son correctas.
     *
     * @return el token de sesion en claro y el de CSRF; solo existen aqui y en la respuesta.
     */
    public NewSession login(String rawEmail, String password) {
        String email = PasswordPolicy.normalizeEmail(rawEmail);
        if (email.isEmpty() || email.length() > PasswordPolicy.MAX_EMAIL_LENGTH || password == null || password.isEmpty()) {
            throw new IdentityException(Kind.VALIDATION, "VALIDATION_ERROR", "Ingresa correo y contraseña.");
        }
        if (attempts.failuresSince(email, ATTEMPT_WINDOW_MINUTES) >= MAX_FAILED_ATTEMPTS) {
            throw new IdentityException(Kind.TOO_MANY_ATTEMPTS, "TOO_MANY_ATTEMPTS",
                    "Demasiados intentos fallidos. Espera unos minutos antes de volver a intentar.");
        }
        Optional<Account> found = accounts.findByEmail(email);
        Optional<Credential> stored = found.flatMap(account -> accounts.credentialOf(account.id()));
        // Derivar siempre la contrasena, incluso sin cuenta: un correo sin registrar debe costar lo
        // mismo que uno registrado, para que el tiempo de respuesta no delate cuales existen (RN-29).
        Credential credential = stored.orElseGet(
                () -> new Credential(PasswordHashes.ABSENT_ACCOUNT_SALT, "", PasswordHashes.CURRENT_ITERATIONS));
        String candidate = PasswordHashes.hash(password, credential.salt(), credential.iterations());
        // Una cuenta derivada con un factor menor se verificaria mas rapido que un correo sin
        // cuenta, y esa diferencia volveria a delatar cuales existen. Se completa el trabajo hasta
        // el factor actual para que todos los caminos cuesten lo mismo.
        padWorkFactor(password, credential);

        boolean granted = found.isPresent() && found.get().active()
                && PasswordHashes.hashMatches(candidate, credential.hash());
        if (!granted) {
            attempts.recordFailure(email);
            throw new IdentityException(Kind.UNAUTHENTICATED, "INVALID_CREDENTIALS", "El correo o la contraseña no son correctos.");
        }
        Account account = found.get();
        attempts.clear(email);
        // La contrasena acaba de llegar en claro, asi que este es el unico momento en que se puede
        // volver a derivar con el factor actual sin pedirsela de nuevo a su dueno.
        if (credential.iterations() < PasswordHashes.CURRENT_ITERATIONS) {
            accounts.replaceCredential(account.id(), derive(password), false);
        }
        return openSession(account);
    }

    /** Resuelve la sesion de una cookie y comprueba el rol exigido. */
    public SessionContext authorize(String rawToken, String requiredRole, boolean allowPendingPasswordChange) {
        if (rawToken == null || rawToken.isBlank()) {
            throw new IdentityException(Kind.UNAUTHENTICATED, "UNAUTHENTICATED", "Inicia sesión para continuar.");
        }
        SessionContext session = sessions.findByTokenHash(Tokens.sha256(rawToken))
                .orElseThrow(() -> new IdentityException(Kind.UNAUTHENTICATED, "UNAUTHENTICATED", "La sesión venció."));
        if (requiredRole != null && !requiredRole.equals(session.account().role())) {
            throw new IdentityException(Kind.FORBIDDEN, "FORBIDDEN", "No tienes permiso para esta operación.");
        }
        if (session.account().mustChangePassword() && !allowPendingPasswordChange) {
            throw new IdentityException(Kind.FORBIDDEN, "PASSWORD_CHANGE_REQUIRED", "Cambia tu contraseña para continuar.");
        }
        sessions.renew(session.tokenHash(), OffsetDateTime.now().plus(SESSION_DURATION));
        return session;
    }

    public void logout(SessionContext session) {
        sessions.deleteByTokenHash(session.tokenHash());
    }

    /** Cambia la contrasena de quien ya inicio sesion, verificando primero la actual. */
    public void changePassword(SessionContext session, String currentPassword, String newPassword) {
        if (!PasswordPolicy.validPassword(newPassword)) {
            throw new IdentityException(Kind.VALIDATION, "VALIDATION_ERROR",
                    "La nueva contraseña debe tener entre 8 y 128 caracteres.");
        }
        long accountId = session.account().id();
        Credential stored = accounts.credentialOf(accountId)
                .orElseThrow(() -> new IdentityException(Kind.UNAUTHENTICATED, "INVALID_CREDENTIALS", "La contraseña actual no es correcta."));
        if (!PasswordHashes.matches(currentPassword == null ? "" : currentPassword, stored.salt(), stored.hash(), stored.iterations())) {
            throw new IdentityException(Kind.UNAUTHENTICATED, "INVALID_CREDENTIALS", "La contraseña actual no es correcta.");
        }
        accounts.replaceCredential(accountId, derive(newPassword), true);
        // Las demas sesiones abiertas dejan de servir: quien conociera la clave anterior pierde acceso.
        sessions.deleteOtherSessionsOfAccount(accountId, session.tokenHash());
    }

    /** Deriva una contrasena con el factor de trabajo vigente y un salt nuevo. */
    public static Credential derive(String password) {
        String salt = PasswordHashes.newSalt();
        return new Credential(salt, PasswordHashes.hash(password, salt, PasswordHashes.CURRENT_ITERATIONS),
                PasswordHashes.CURRENT_ITERATIONS);
    }

    private NewSession openSession(Account account) {
        String token = Tokens.random();
        String csrf = Tokens.random();
        OffsetDateTime expires = OffsetDateTime.now().plus(SESSION_DURATION);
        sessions.create(Tokens.sha256(token), account.id(), Tokens.sha256(csrf), csrf, expires);
        accounts.touchLastAccess(account.id());
        return new NewSession(token, csrf, account, expires);
    }

    private static void padWorkFactor(String password, Credential credential) {
        int missing = PasswordHashes.CURRENT_ITERATIONS - credential.iterations();
        if (missing > 0) PasswordHashes.hash(password, credential.salt(), missing);
    }

    /** Sesion recien abierta: los secretos en claro solo viven en este objeto. */
    public record NewSession(String token, String csrfToken, Account account, OffsetDateTime expiresAt) {}
}

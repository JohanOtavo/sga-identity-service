package edu.sga.identity;

import edu.sga.identity.domain.Account;
import edu.sga.identity.domain.AccountDirectory;
import edu.sga.identity.domain.AccountRepository;
import edu.sga.identity.domain.AuthenticationService;
import edu.sga.identity.domain.BrandingService;
import edu.sga.identity.domain.BrandingSettings;
import edu.sga.identity.domain.IdentityException;
import edu.sga.identity.domain.IdentityException.Kind;
import edu.sga.identity.domain.PasswordResetService;
import edu.sga.identity.domain.Roles;
import edu.sga.identity.domain.SessionContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Capa de presentacion del servicio de identidad.
 *
 * <p>Traduce HTTP a llamadas de negocio y de vuelta. No contiene SQL ni decisiones de negocio:
 * esas viven en {@code edu.sga.identity.domain} (ADR-005), donde pueden probarse sin un servidor.
 */
@RestController
@RequestMapping("/v1/identity")
public class IdentityController {
    private final AuthenticationService authentication;
    private final AccountDirectory accounts;
    private final BrandingService branding;
    private final PasswordResetService passwordResets;
    private final RequestSecurity security;

    public IdentityController(AuthenticationService authentication, AccountDirectory accounts,
            BrandingService branding, PasswordResetService passwordResets, RequestSecurity security) {
        this.authentication = authentication;
        this.accounts = accounts;
        this.branding = branding;
        this.passwordResets = passwordResets;
        this.security = security;
    }

    @GetMapping("/branding")
    public Map<String, Object> branding() {
        return present(branding.current());
    }

    @PatchMapping("/branding")
    @Transactional
    public Map<String, Object> updateBranding(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        authorizeWrite(request, Roles.ADMINISTRATOR);
        return present(branding.update(string(body.get("institutionName")), stringOrNull(body.get("logoUrl")),
                string(body.get("primaryColor")), string(body.get("accentColor"))));
    }

    @PostMapping("/sessions")
    @Transactional
    public Map<String, Object> login(@RequestBody Map<String, Object> body, HttpServletResponse response) {
        AuthenticationService.NewSession opened =
                authentication.login(string(body.get("email")), string(body.get("password")));
        response.addHeader("Set-Cookie",
                security.sessionCookie(opened.token(), AuthenticationService.SESSION_DURATION).toString());
        Account account = opened.account();
        return Map.of("accountId", Long.toString(account.id()), "personId", account.personId(),
                "email", account.email(), "role", account.role(),
                "mustChangePassword", account.mustChangePassword(),
                "expiresAt", opened.expiresAt().toString(), "csrfToken", opened.csrfToken());
    }

    @GetMapping("/sessions/me")
    public Map<String, Object> currentSession(HttpServletRequest request) {
        SessionContext session = authorizeRead(request, null);
        Account account = session.account();
        return Map.of("accountId", Long.toString(account.id()), "personId", account.personId(),
                "email", account.email(), "role", account.role(),
                "mustChangePassword", account.mustChangePassword(),
                "expiresAt", session.expiresAt().toString(), "csrfToken", session.csrfToken());
    }

    @DeleteMapping("/sessions/current")
    @Transactional
    public void logout(HttpServletRequest request, HttpServletResponse response) {
        authentication.logout(authorizeWrite(request, null));
        response.addHeader("Set-Cookie", security.sessionCookie("", Duration.ZERO).toString());
    }

    @PatchMapping("/me/password")
    @Transactional
    public void changePassword(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        authentication.changePassword(authorizeWrite(request, null),
                string(body.get("currentPassword")), string(body.get("newPassword")));
    }

    @GetMapping("/roles")
    public Map<String, Object> roles(HttpServletRequest request) {
        authorizeRead(request, Roles.ADMINISTRATOR);
        return Map.of("items", Roles.ALL);
    }

    @GetMapping("/accounts")
    public Map<String, Object> accounts(@RequestParam(required = false) String email,
            @RequestParam(required = false) String role, @RequestParam(required = false) String status,
            @RequestParam(required = false) Boolean mustChangePassword,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int pageSize, HttpServletRequest request) {
        authorizeRead(request, Roles.ADMINISTRATOR);
        AccountRepository.Page found = accounts.list(email, role, status, mustChangePassword, page, pageSize);
        return Map.of("items", found.items().stream().map(IdentityController::present).toList(),
                "page", Math.max(0, page),
                "pageSize", Math.min(AccountDirectory.MAX_PAGE_SIZE, Math.max(1, pageSize)),
                "total", found.total());
    }

    @PostMapping("/accounts")
    @Transactional
    public Map<String, Object> createAccount(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        authorizeWrite(request, Roles.ADMINISTRATOR);
        return present(accounts.create(string(body.get("personId")), string(body.get("email")),
                string(body.get("temporaryPassword")), string(body.get("role"))));
    }

    @GetMapping("/accounts/{accountId}")
    public Map<String, Object> account(@PathVariable long accountId, HttpServletRequest request) {
        authorizeRead(request, Roles.ADMINISTRATOR);
        return present(accounts.get(accountId));
    }

    @PatchMapping("/accounts/{accountId}/role")
    @Transactional
    public Map<String, Object> changeRole(@PathVariable long accountId,
            @RequestBody Map<String, Object> body, HttpServletRequest request) {
        authorizeWrite(request, Roles.ADMINISTRATOR);
        return present(accounts.changeRole(accountId, string(body.get("role"))));
    }

    @PatchMapping("/accounts/{accountId}/status")
    @Transactional
    public Map<String, Object> changeStatus(@PathVariable long accountId,
            @RequestBody Map<String, Object> body, HttpServletRequest request) {
        authorizeWrite(request, Roles.ADMINISTRATOR);
        return present(accounts.changeStatus(accountId, string(body.get("status"))));
    }

    @GetMapping("/internal/session/role")
    public Map<String, Object> internalSessionRole(HttpServletRequest request) {
        security.requireServiceToken(request);
        SessionContext session = authentication.authorize(security.sessionToken(request), null, true);
        // El gateway marca las escrituras: solo entonces se exige el token CSRF.
        if ("true".equalsIgnoreCase(request.getHeader("X-SGA-Write-Request"))) {
            security.verifyCsrf(request, session.csrfHash());
        }
        return Map.of("role", session.account().role(), "personId", session.account().personId());
    }

    @PatchMapping("/internal/people/{personId}/status")
    @Transactional
    public Map<String, Object> synchronizePersonStatus(@PathVariable long personId,
            @RequestBody Map<String, Object> body, HttpServletRequest request) {
        security.requireServiceToken(request);
        if (!"INACTIVO".equals(body.get("status"))) {
            throw new IdentityException(Kind.VALIDATION, "VALIDATION_ERROR", "Solicitud interna inválida.");
        }
        return Map.of("updatedAccounts", accounts.deactivatePerson(Long.toString(personId)));
    }

    @PostMapping("/password-reset-requests")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public Map<String, Object> requestPasswordReset(@RequestBody Map<String, Object> body) {
        passwordResets.requestLink(string(body.get("email")));
        return Map.of("message", "Si el correo corresponde a una cuenta activa, recibiras instrucciones.");
    }

    @PostMapping("/password-resets")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Transactional
    public void confirmPasswordReset(@RequestBody Map<String, Object> body) {
        passwordResets.confirm(string(body.get("token")), string(body.get("newPassword")));
    }

    /** Lectura: basta una sesion valida con el rol exigido. */
    private SessionContext authorizeRead(HttpServletRequest request, String requiredRole) {
        return authentication.authorize(security.sessionToken(request), requiredRole,
                allowsPendingPasswordChange(request));
    }

    /** Escritura: ademas de la sesion, el origen y el token CSRF. */
    private SessionContext authorizeWrite(HttpServletRequest request, String requiredRole) {
        SessionContext session = authorizeRead(request, requiredRole);
        security.verifyCsrf(request, session.csrfHash());
        return session;
    }

    /** Con la contrasena pendiente de cambio solo se permite consultarla sesion y cambiarla. */
    private static boolean allowsPendingPasswordChange(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path.endsWith("/me/password") || path.endsWith("/sessions/me");
    }

    private static Map<String, Object> present(Account account) {
        Map<String, Object> result = new HashMap<>();
        result.put("accountId", Long.toString(account.id()));
        result.put("personId", account.personId());
        result.put("email", account.email());
        result.put("role", account.role());
        result.put("status", account.status());
        result.put("mustChangePassword", account.mustChangePassword());
        result.put("lastAccessAt", account.lastAccessAt() == null ? null : account.lastAccessAt().toString());
        result.put("createdAt", account.createdAt() == null ? null : account.createdAt().toString());
        return result;
    }

    private static Map<String, Object> present(BrandingSettings settings) {
        Map<String, Object> result = new HashMap<>();
        result.put("institutionName", settings.institutionName());
        result.put("logoUrl", settings.logoUrl());
        result.put("primaryColor", settings.primaryColor());
        result.put("accentColor", settings.accentColor());
        return result;
    }

    private static String string(Object value) { return value instanceof String text ? text : ""; }

    private static String stringOrNull(Object value) { return value instanceof String text ? text : null; }
}

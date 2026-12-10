package edu.sga.identity;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/v1/identity")
public class IdentityController {
    private static final List<Map<String, String>> ROLES = List.of(
            Map.of("code", "ADMINISTRADOR", "label", "Administrador"),
            Map.of("code", "DOCENTE", "label", "Docente"),
            Map.of("code", "ESTUDIANTE", "label", "Estudiante"));
    private static final Pattern EMAIL = Pattern.compile("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$");
    private final JdbcTemplate jdbc;
    private final LoginThrottle throttle;
    private final PasswordResets passwordResets;

    public IdentityController(JdbcTemplate jdbc, LoginThrottle throttle, PasswordResets passwordResets) {
        this.jdbc = jdbc;
        this.throttle = throttle;
        this.passwordResets = passwordResets;
    }

    @GetMapping("/branding")
    public Map<String, Object> branding() {
        return jdbc.queryForMap("""
                SELECT institution_name AS "institutionName", logo_url AS "logoUrl",
                    trim(primary_color) AS "primaryColor", trim(accent_color) AS "accentColor"
                FROM institution_branding WHERE singleton = TRUE
                """);
    }

    @PatchMapping("/branding")
    public Map<String, Object> updateBranding(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        require(request, "ADMINISTRADOR", true);
        String name = string(body.get("institutionName")).trim();
        String logo = body.get("logoUrl") == null ? null : string(body.get("logoUrl")).trim();
        String primary = string(body.get("primaryColor"));
        String accent = string(body.get("accentColor"));
        if (name.isEmpty() || name.length() > 100 || (logo != null && !logo.isEmpty() && (logo.length() > 500 || !logo.matches("(?i)^(https://|/)[^\\s]*$")))
                || !primary.matches("(?i)^#[0-9a-f]{6}$") || !accent.matches("(?i)^#[0-9a-f]{6}$")) {
            fail(HttpStatus.BAD_REQUEST, "VALIDATION_ERROR", "Revisa el nombre, logo y colores institucionales.");
        }
        jdbc.update("""
                UPDATE institution_branding SET institution_name=?, logo_url=?, primary_color=?, accent_color=?, updated_at=now()
                WHERE singleton=TRUE
                """, name, logo == null || logo.isEmpty() ? null : logo, primary, accent);
        return branding();
    }

    @PostMapping("/sessions")
    @Transactional
    public Map<String, Object> login(@RequestBody Map<String, Object> body, HttpServletResponse response) {
        String email = string(body.get("email")).trim().toLowerCase();
        String password = string(body.get("password"));
        if (email.isEmpty() || email.length() > 254 || password.isEmpty()) fail(HttpStatus.BAD_REQUEST, "VALIDATION_ERROR", "Ingresa correo y contraseña.");
        if (throttle.blocked(email)) {
            fail(HttpStatus.TOO_MANY_REQUESTS, "TOO_MANY_ATTEMPTS",
                    "Demasiados intentos fallidos. Espera unos minutos antes de volver a intentar.");
        }
        List<Map<String, Object>> rows = jdbc.queryForList("SELECT * FROM account WHERE email=?", email);
        Map<String, Object> found = rows.isEmpty() ? null : rows.getFirst();
        // Derivar siempre la contraseña, incluso sin cuenta: un correo sin registrar debe costar lo
        // mismo que uno registrado, para que el tiempo de respuesta no delate cuáles existen (RN-29).
        String salt = found == null ? PasswordHashes.ABSENT_ACCOUNT_SALT : string(found.get("password_salt")).trim();
        int iterations = found == null ? PasswordHashes.CURRENT_ITERATIONS : ((Number) found.get("password_iterations")).intValue();
        String candidate = PasswordHashes.hash(password, salt, iterations);
        // Una cuenta derivada con un factor menor se verificaria mas rapido que un correo sin
        // cuenta, y esa diferencia volveria a delatar cuales existen. Se completa el trabajo
        // hasta el factor actual para que todos los caminos cuesten lo mismo.
        if (iterations < PasswordHashes.CURRENT_ITERATIONS) {
            PasswordHashes.hash(password, salt, PasswordHashes.CURRENT_ITERATIONS - iterations);
        }
        boolean granted = found != null && "ACTIVO".equals(found.get("status"))
                && PasswordHashes.hashMatches(candidate, string(found.get("password_hash")).trim());
        if (!granted) {
            throttle.recordFailure(email);
            fail(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "El correo o la contraseña no son correctos.");
        }
        throttle.clear(email);
        Map<String, Object> account = found;
        // La contrasena acaba de llegar en claro, asi que este es el unico momento en que se
        // puede volver a derivar con el factor actual sin pedirsela de nuevo a su dueno.
        if (iterations < PasswordHashes.CURRENT_ITERATIONS) {
            String upgraded = PasswordHashes.newSalt();
            jdbc.update("UPDATE account SET password_hash=?,password_salt=?,password_iterations=? WHERE id=?",
                    PasswordHashes.hash(password, upgraded, PasswordHashes.CURRENT_ITERATIONS), upgraded,
                    PasswordHashes.CURRENT_ITERATIONS, account.get("id"));
        }
        String token = randomToken();
        String csrf = randomToken();
        OffsetDateTime expires = OffsetDateTime.now().plusMinutes(30);
        jdbc.update("INSERT INTO account_session(token_hash,account_id,csrf_hash,csrf_token,expires_at) VALUES(?,?,?,?,?)",
                digest(token), account.get("id"), digest(csrf), csrf, expires);
        jdbc.update("UPDATE account SET last_access_at=now() WHERE id=?", account.get("id"));
        response.addHeader("Set-Cookie", sessionCookie(token, Duration.ofMinutes(30)).toString());
        return Map.of("accountId", account.get("id").toString(), "personId", account.get("person_id"),
                "email", account.get("email"), "role", account.get("role"),
                "mustChangePassword", account.get("must_change_password"), "expiresAt", expires.toString(), "csrfToken", csrf);
    }

    @GetMapping("/sessions/me")
    public Map<String, Object> currentSession(HttpServletRequest request) {
        Map<String, Object> session = require(request, null, false);
        return Map.of("accountId", session.get("accountId"), "personId", session.get("personId"),
                "email", session.get("email"), "role", session.get("role"),
                "mustChangePassword", session.get("mustChangePassword"), "expiresAt", session.get("expiresAt"),
                "csrfToken", session.get("csrfToken"));
    }

    @DeleteMapping("/sessions/current")
    @Transactional
    public void logout(HttpServletRequest request, HttpServletResponse response) {
        Map<String, Object> session = require(request, null, true);
        jdbc.update("DELETE FROM account_session WHERE token_hash=?", session.get("tokenHash"));
        response.addHeader("Set-Cookie", sessionCookie("", Duration.ZERO).toString());
    }

    @PatchMapping("/me/password")
    @Transactional
    public void changePassword(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        Map<String, Object> session = require(request, null, true);
        String currentPassword = string(body.get("currentPassword"));
        String newPassword = string(body.get("newPassword"));
        if (newPassword.length() < 8 || newPassword.length() > 128) fail(HttpStatus.BAD_REQUEST, "VALIDATION_ERROR", "La nueva contraseña debe tener entre 8 y 128 caracteres.");
        Map<String, Object> account = jdbc.queryForMap("SELECT password_hash, password_salt, password_iterations FROM account WHERE id=?", session.get("accountIdValue"));
        if (!PasswordHashes.matches(currentPassword, string(account.get("password_salt")).trim(), string(account.get("password_hash")).trim(),
                ((Number) account.get("password_iterations")).intValue())) {
            fail(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "La contraseña actual no es correcta.");
        }
        String salt = PasswordHashes.newSalt();
        jdbc.update("UPDATE account SET password_hash=?,password_salt=?,password_iterations=?,must_change_password=FALSE WHERE id=?",
                PasswordHashes.hash(newPassword, salt, PasswordHashes.CURRENT_ITERATIONS), salt,
                PasswordHashes.CURRENT_ITERATIONS, session.get("accountIdValue"));
        jdbc.update("DELETE FROM account_session WHERE account_id=? AND token_hash<>?", session.get("accountIdValue"), session.get("tokenHash"));
    }

    @GetMapping("/roles")
    public Map<String, Object> roles(HttpServletRequest request) {
        require(request, "ADMINISTRADOR", false);
        return Map.of("items", ROLES);
    }

    @GetMapping("/accounts")
    public Map<String, Object> accounts(@RequestParam(required = false) String email,
            @RequestParam(required = false) String role, @RequestParam(required = false) String status,
            @RequestParam(required = false) Boolean mustChangePassword,
            @RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "20") int pageSize,
            HttpServletRequest request) {
        require(request, "ADMINISTRADOR", false);
        int safePage = Math.max(0, page);
        int safeSize = Math.min(100, Math.max(1, pageSize));
        StringBuilder where = new StringBuilder(" WHERE TRUE");
        List<Object> values = new ArrayList<>();
        if (email != null && !email.isBlank()) { where.append(" AND email ILIKE ?"); values.add("%" + email.trim().toLowerCase() + "%"); }
        if (validRole(role)) { where.append(" AND role=?"); values.add(role); }
        if ("ACTIVO".equals(status) || "INACTIVO".equals(status)) { where.append(" AND status=?"); values.add(status); }
        if (mustChangePassword != null) { where.append(" AND must_change_password=?"); values.add(mustChangePassword); }
        Integer total = jdbc.queryForObject("SELECT count(*) FROM account" + where, Integer.class, values.toArray());
        List<Map<String, Object>> rows = jdbc.queryForList("SELECT * FROM account" + where + " ORDER BY created_at DESC LIMIT ? OFFSET ?",
                append(values, safeSize, safePage * safeSize).toArray());
        return Map.of("items", rows.stream().map(this::present).toList(), "page", safePage,
                "pageSize", safeSize, "total", total == null ? 0 : total);
    }

    @PostMapping("/accounts")
    @Transactional
    public Map<String, Object> createAccount(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        require(request, "ADMINISTRADOR", true);
        String personId = string(body.get("personId")).trim();
        String email = string(body.get("email")).trim().toLowerCase();
        String password = string(body.get("temporaryPassword"));
        String role = string(body.get("role"));
        if (!personId.matches("\\d+") || !EMAIL.matcher(email).matches() || email.length() > 254 || !validRole(role)
                || password.length() < 8 || password.length() > 128) {
            fail(HttpStatus.BAD_REQUEST, "VALIDATION_ERROR", "Revisa persona, correo, rol y contraseña temporal.");
        }
        verifyActivePerson(personId);
        String salt = PasswordHashes.newSalt();
        try {
            Long id = jdbc.queryForObject("""
                    INSERT INTO account(person_id,email,password_hash,password_salt,password_iterations,role,status,must_change_password)
                    VALUES(?,?,?,?,?,?,'ACTIVO',TRUE) RETURNING id
                    """, Long.class, personId, email, PasswordHashes.hash(password, salt, PasswordHashes.CURRENT_ITERATIONS),
                    salt, PasswordHashes.CURRENT_ITERATIONS, role);
            return present(jdbc.queryForMap("SELECT * FROM account WHERE id=?", id));
        } catch (DuplicateKeyException exception) {
            fail(HttpStatus.CONFLICT, "ACCOUNT_ALREADY_EXISTS", "El correo o la persona ya tiene una cuenta de acceso.");
            return Map.of();
        }
    }

    @GetMapping("/accounts/{accountId}")
    public Map<String, Object> account(@org.springframework.web.bind.annotation.PathVariable long accountId, HttpServletRequest request) {
        require(request, "ADMINISTRADOR", false);
        return present(findAccount(accountId));
    }

    @PatchMapping("/accounts/{accountId}/role")
    @Transactional
    public Map<String, Object> changeRole(@org.springframework.web.bind.annotation.PathVariable long accountId,
            @RequestBody Map<String, Object> body, HttpServletRequest request) {
        require(request, "ADMINISTRADOR", true);
        String role = string(body.get("role"));
        if (!validRole(role)) fail(HttpStatus.BAD_REQUEST, "VALIDATION_ERROR", "Selecciona un rol válido.");
        jdbc.queryForList("SELECT pg_advisory_xact_lock(881223)");
        Map<String, Object> existing = findAccount(accountId);
        if ("ADMINISTRADOR".equals(existing.get("role")) && "ACTIVO".equals(existing.get("status")) && !"ADMINISTRADOR".equals(role)) preserveAdministrator(accountId);
        jdbc.update("UPDATE account SET role=? WHERE id=?", role, accountId);
        return present(findAccount(accountId));
    }

    @PatchMapping("/accounts/{accountId}/status")
    @Transactional
    public Map<String, Object> changeStatus(@org.springframework.web.bind.annotation.PathVariable long accountId,
            @RequestBody Map<String, Object> body, HttpServletRequest request) {
        require(request, "ADMINISTRADOR", true);
        String status = string(body.get("status"));
        if (!"ACTIVO".equals(status) && !"INACTIVO".equals(status)) fail(HttpStatus.BAD_REQUEST, "VALIDATION_ERROR", "Selecciona un estado válido.");
        jdbc.queryForList("SELECT pg_advisory_xact_lock(881223)");
        Map<String, Object> existing = findAccount(accountId);
        if ("ADMINISTRADOR".equals(existing.get("role")) && "ACTIVO".equals(existing.get("status")) && "INACTIVO".equals(status)) preserveAdministrator(accountId);
        jdbc.update("UPDATE account SET status=? WHERE id=?", status, accountId);
        if ("INACTIVO".equals(status)) jdbc.update("DELETE FROM account_session WHERE account_id=?", accountId);
        return present(findAccount(accountId));
    }

    @GetMapping("/internal/session/role")
    public Map<String, Object> internalSessionRole(HttpServletRequest request) {
        requireServiceToken(request);
        Map<String, Object> session = require(request, null, false);
        if ("true".equalsIgnoreCase(request.getHeader("X-SGA-Write-Request"))) {
            verifyCsrf(request, string(request.getHeader("X-CSRF-Token")), string(session.get("csrfHash")));
        }
        return Map.of("role", session.get("role"), "personId", session.get("personId").toString());
    }

    @PatchMapping("/internal/people/{personId}/status")
    @Transactional
    public Map<String, Object> synchronizePersonStatus(@org.springframework.web.bind.annotation.PathVariable long personId,
            @RequestBody Map<String, Object> body, HttpServletRequest request) {
        requireServiceToken(request);
        if (!"INACTIVO".equals(body.get("status"))) fail(HttpStatus.BAD_REQUEST, "VALIDATION_ERROR", "Solicitud interna inválida.");
        List<Map<String, Object>> administrators = jdbc.queryForList("SELECT id FROM account WHERE person_id=? AND role='ADMINISTRADOR' AND status='ACTIVO'", Long.toString(personId));
        if (!administrators.isEmpty()) {
            jdbc.queryForList("SELECT pg_advisory_xact_lock(881223)");
            for (Map<String, Object> administrator : administrators) preserveAdministrator(((Number) administrator.get("id")).longValue());
        }
        Integer updated = jdbc.update("UPDATE account SET status='INACTIVO' WHERE person_id=?", Long.toString(personId));
        jdbc.update("DELETE FROM account_session WHERE account_id IN (SELECT id FROM account WHERE person_id=? AND status='INACTIVO')", Long.toString(personId));
        return Map.of("updatedAccounts", updated == null ? 0 : updated);
    }

    @PostMapping("/password-reset-requests")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public Map<String, Object> requestPasswordReset(@RequestBody Map<String, Object> body) {
        String email = string(body.get("email")).trim().toLowerCase();
        if (email.isEmpty() || email.length() > 254 || !EMAIL.matcher(email).matches()) {
            fail(HttpStatus.BAD_REQUEST, "VALIDATION_ERROR", "Ingresa un correo valido.");
        }
        if (!PasswordResets.configured()) {
            fail(HttpStatus.SERVICE_UNAVAILABLE, "MAIL_NOT_CONFIGURED",
                    "El correo institucional aun no esta configurado. Pide el restablecimiento al administrador.");
        }
        // Se responde antes de buscar la cuenta: ni el contenido ni el tiempo de respuesta
        // distinguen un correo registrado de uno que no lo esta (RN-29).
        passwordResets.deliver(email);
        return Map.of("message", "Si el correo corresponde a una cuenta activa, recibiras instrucciones.");
    }

    @PostMapping("/password-resets")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Transactional
    public void confirmPasswordReset(@RequestBody Map<String, Object> body) {
        String token = string(body.get("token"));
        String newPassword = string(body.get("newPassword"));
        if (token.length() < 32 || token.length() > 128 || newPassword.length() < 8 || newPassword.length() > 128) {
            fail(HttpStatus.BAD_REQUEST, "VALIDATION_ERROR", "El enlace o la contrasena no cumplen los requisitos.");
        }
        // FOR UPDATE OF r bloquea la fila del enlace: si llegan dos peticiones con el mismo
        // token a la vez, la segunda espera y encuentra used_at ya puesto.
        List<Map<String, Object>> found = jdbc.queryForList("""
                SELECT r.account_id FROM password_reset_request r JOIN account a ON a.id = r.account_id
                WHERE r.token_hash = ? AND r.used_at IS NULL AND r.expires_at > now() AND a.status = 'ACTIVO'
                FOR UPDATE OF r
                """, digest(token));
        if (found.isEmpty()) {
            fail(HttpStatus.GONE, "RESET_TOKEN_INVALID", "El enlace vencio, ya se uso o no es valido.");
        }
        long accountId = ((Number) found.getFirst().get("account_id")).longValue();
        String salt = PasswordHashes.newSalt();
        jdbc.update("UPDATE account SET password_hash=?,password_salt=?,password_iterations=?,must_change_password=FALSE WHERE id=?",
                PasswordHashes.hash(newPassword, salt, PasswordHashes.CURRENT_ITERATIONS), salt,
                PasswordHashes.CURRENT_ITERATIONS, accountId);
        // Cualquier otro enlace pendiente deja de servir y las sesiones abiertas se cierran:
        // si alguien mas conocia la contrasena anterior, pierde el acceso aqui (RN-31).
        jdbc.update("UPDATE password_reset_request SET used_at=now() WHERE account_id=? AND used_at IS NULL", accountId);
        jdbc.update("DELETE FROM account_session WHERE account_id=?", accountId);
        // Quien recupera su cuenta no debe quedar fuera por los intentos fallidos de otro.
        jdbc.update("DELETE FROM login_attempt WHERE email = (SELECT email FROM account WHERE id=?)", accountId);
    }

    private void verifyActivePerson(String personId) {
        String serviceUrl = System.getenv("PEOPLE_SERVICE_URL");
        String serviceToken = System.getenv("SERVICE_API_TOKEN");
        if (serviceUrl == null || serviceToken == null || serviceToken.length() < 32) fail(HttpStatus.SERVICE_UNAVAILABLE, "PERSON_SERVICE_UNAVAILABLE", "El servicio de personas no está configurado.");
        try {
            Map<?, ?> person = org.springframework.web.client.RestClient.create(serviceUrl).get()
                    .uri("/v1/people/{id}", personId).header("X-SGA-Service-Token", serviceToken)
                    .retrieve().body(Map.class);
            if (person == null || !"ACTIVO".equals(person.get("status"))) fail(HttpStatus.NOT_FOUND, "PERSON_NOT_FOUND", "La persona no existe o está inactiva.");
        } catch (org.springframework.web.client.RestClientResponseException exception) {
            if (exception.getStatusCode().value() == 404) fail(HttpStatus.NOT_FOUND, "PERSON_NOT_FOUND", "La persona no existe.");
            fail(HttpStatus.SERVICE_UNAVAILABLE, "PERSON_SERVICE_UNAVAILABLE", "El servicio de personas no está disponible.");
        } catch (RuntimeException exception) {
            if (exception instanceof ResponseStatusException) throw exception;
            fail(HttpStatus.SERVICE_UNAVAILABLE, "PERSON_SERVICE_UNAVAILABLE", "No fue posible validar la persona.");
        }
    }

    private void preserveAdministrator(long accountId) {
        Integer count = jdbc.queryForObject("SELECT count(*) FROM account WHERE role='ADMINISTRADOR' AND status='ACTIVO' AND id<>?", Integer.class, accountId);
        if (count == null || count < 1) fail(HttpStatus.CONFLICT, "LAST_ADMINISTRATOR", "Debe permanecer al menos una cuenta administradora activa.");
    }

    private Map<String, Object> require(HttpServletRequest request, String requiredRole, boolean csrf) {
        String token = null;
        Cookie[] cookies = request.getCookies();
        if (cookies != null) for (Cookie cookie : cookies) if ("SGA_SESSION".equals(cookie.getName())) token = cookie.getValue();
        if (token == null || token.isBlank()) fail(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED", "Inicia sesión para continuar.");
        List<Map<String, Object>> sessions = jdbc.queryForList("""
                SELECT a.id AS account_id, a.person_id, a.email, a.role, a.must_change_password,
                    s.csrf_hash, s.csrf_token, s.expires_at
                FROM account_session s JOIN account a ON a.id=s.account_id
                WHERE s.token_hash=? AND s.expires_at>now() AND a.status='ACTIVO'
                """, digest(token));
        if (sessions.isEmpty()) fail(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED", "La sesión venció.");
        Map<String, Object> current = sessions.getFirst();
        if (requiredRole != null && !requiredRole.equals(current.get("role"))) fail(HttpStatus.FORBIDDEN, "FORBIDDEN", "No tienes permiso para esta operación.");
        if (csrf) verifyCsrf(request, string(request.getHeader("X-CSRF-Token")), string(current.get("csrf_hash")));
        if (Boolean.TRUE.equals(current.get("must_change_password")) && !request.getRequestURI().endsWith("/me/password") && !request.getRequestURI().endsWith("/sessions/me")) {
            fail(HttpStatus.FORBIDDEN, "PASSWORD_CHANGE_REQUIRED", "Cambia tu contraseña para continuar.");
        }
        jdbc.update("UPDATE account_session SET expires_at=now()+interval '30 minutes' WHERE token_hash=?", digest(token));
        Map<String, Object> result = new HashMap<>();
        result.put("accountId", current.get("account_id").toString());
        result.put("accountIdValue", current.get("account_id"));
        result.put("personId", current.get("person_id"));
        result.put("email", current.get("email"));
        result.put("role", current.get("role"));
        result.put("mustChangePassword", current.get("must_change_password"));
        result.put("expiresAt", current.get("expires_at").toString());
        result.put("csrfToken", current.get("csrf_token"));
        result.put("csrfHash", current.get("csrf_hash"));
        result.put("tokenHash", digest(token));
        return result;
    }

    private void verifyCsrf(HttpServletRequest request, String supplied, String expectedHash) {
        String origin = request.getHeader("Origin");
        String forwardedHost = first(request.getHeader("X-Forwarded-Host"), request.getHeader("Host"));
        String forwardedProto = first(request.getHeader("X-Forwarded-Proto"), "http");
        String configuredOrigin = System.getenv("APP_PUBLIC_URL");
        boolean sameOrigin = origin != null && forwardedHost != null && origin.equals(forwardedProto + "://" + forwardedHost);
        boolean configuredOriginAllowed = origin != null && configuredOrigin != null
                && origin.equals(configuredOrigin.replaceAll("/+$", ""));
        boolean nativeOrigin = origin == null && "true".equalsIgnoreCase(request.getHeader("X-SGA-Native-Client"));
        if (supplied.isBlank() || (!sameOrigin && !configuredOriginAllowed && !nativeOrigin)
                || !MessageDigest.isEqual(digest(supplied).getBytes(StandardCharsets.US_ASCII), expectedHash.getBytes(StandardCharsets.US_ASCII))) {
            fail(HttpStatus.FORBIDDEN, "CSRF_REJECTED", "No fue posible validar el origen de la solicitud.");
        }
    }

    private void requireServiceToken(HttpServletRequest request) {
        String expected = System.getenv("SERVICE_API_TOKEN");
        String supplied = request.getHeader("X-SGA-Service-Token");
        if (expected == null || expected.length() < 32 || supplied == null
                || !MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8), supplied.getBytes(StandardCharsets.UTF_8))) {
            fail(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED", "No tienes acceso a este recurso.");
        }
    }

    private Map<String, Object> findAccount(long accountId) {
        try { return jdbc.queryForMap("SELECT * FROM account WHERE id=?", accountId); }
        catch (org.springframework.dao.EmptyResultDataAccessException exception) { fail(HttpStatus.NOT_FOUND, "ACCOUNT_NOT_FOUND", "No se encontró la cuenta."); return Map.of(); }
    }

    private Map<String, Object> present(Map<String, Object> row) {
        Map<String, Object> account = new HashMap<>();
        account.put("accountId", row.get("id").toString());
        account.put("personId", row.get("person_id").toString());
        account.put("email", row.get("email"));
        account.put("role", row.get("role"));
        account.put("status", row.get("status"));
        account.put("mustChangePassword", row.get("must_change_password"));
        Object lastAccess = row.get("last_access_at");
        account.put("lastAccessAt", lastAccess == null ? null : lastAccess.toString());
        account.put("createdAt", row.get("created_at").toString());
        return account;
    }

    private ResponseCookie sessionCookie(String token, Duration maxAge) {
        return ResponseCookie.from("SGA_SESSION", token).httpOnly(true).secure("production".equalsIgnoreCase(System.getenv("APP_ENV")))
                .sameSite("Lax").path("/").maxAge(maxAge).build();
    }

    private static String randomToken() { return Tokens.random(); }

    private static String digest(String value) { return Tokens.sha256(value); }

    private static String string(Object value) { return value instanceof String text ? text : ""; }
    private static boolean validRole(String role) { return ROLES.stream().anyMatch(item -> item.get("code").equals(role)); }
    private static String first(String a, String b) { return a == null || a.isBlank() ? b : a.split(",")[0].trim(); }
    private static List<Object> append(List<Object> values, Object... suffix) { List<Object> result = new ArrayList<>(values); result.addAll(List.of(suffix)); return result; }

    private static void fail(HttpStatus status, String code, String message) {
        throw new ResponseStatusException(status, code + "|" + message);
    }
}

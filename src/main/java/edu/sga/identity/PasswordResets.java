package edu.sga.identity;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;

/**
 * Restablecimiento de contrasena por autoservicio (ADR-012).
 *
 * <p>El trabajo se hace fuera del hilo de la peticion a proposito. La pantalla responde siempre
 * lo mismo haya o no una cuenta con ese correo (RN-29), pero si el envio ocurriera dentro de la
 * peticion, atender un correo registrado tardaria mucho mas que descartar uno que no existe y el
 * tiempo de respuesta volveria a delatarlo. Al responder antes de empezar, ambos casos duran igual.
 */
@Component
class PasswordResets {
    static final int MAX_REQUESTS_PER_HOUR = 3;
    static final int VALIDITY_MINUTES = 30;

    private static final Logger log = LoggerFactory.getLogger(PasswordResets.class);

    private final JdbcTemplate jdbc;
    private final JavaMailSender mailer;

    PasswordResets(JdbcTemplate jdbc, JavaMailSender mailer) {
        this.jdbc = jdbc;
        this.mailer = mailer;
    }

    /** El correo institucional es opcional: cada instalacion decide si lo configura. */
    static boolean configured() {
        return filled(System.getenv("SMTP_HOST")) && filled(System.getenv("SMTP_FROM"));
    }

    @Async
    void deliver(String email) {
        try {
            List<Map<String, Object>> accounts = jdbc.queryForList(
                    "SELECT id, email FROM account WHERE email=? AND status='ACTIVO'", email);
            if (accounts.isEmpty()) return;

            Map<String, Object> account = accounts.getFirst();
            long accountId = ((Number) account.get("id")).longValue();
            Integer recent = jdbc.queryForObject(
                    "SELECT count(*) FROM password_reset_request WHERE account_id=? AND created_at > now() - interval '1 hour'",
                    Integer.class, accountId);
            if (recent != null && recent >= MAX_REQUESTS_PER_HOUR) {
                log.info("Solicitud de restablecimiento descartada por exceso de intentos en la ultima hora");
                return;
            }

            String token = Tokens.random();
            jdbc.update("INSERT INTO password_reset_request(token_hash,account_id,expires_at) VALUES(?,?,?)",
                    Tokens.sha256(token), accountId, OffsetDateTime.now().plusMinutes(VALIDITY_MINUTES));
            send(String.valueOf(account.get("email")), token);
        } catch (RuntimeException exception) {
            // El cliente ya recibio la respuesta generica, asi que el fallo solo puede registrarse.
            log.error("No fue posible atender una solicitud de restablecimiento", exception);
        }
    }

    private void send(String recipient, String token) {
        String base = System.getenv().getOrDefault("APP_PUBLIC_URL", "http://localhost:8089").replaceAll("/+$", "");
        String link = base + "/?reset=" + token;
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(System.getenv("SMTP_FROM"));
        message.setTo(recipient);
        message.setSubject("Restablece tu acceso institucional");
        message.setText("""
                Recibimos una solicitud para cambiar la contrasena de tu cuenta.

                Abre este enlace dentro de los proximos %d minutos:

                %s

                Si no solicitaste el cambio, ignora este mensaje: tu contrasena no cambia hasta
                que alguien abra el enlace y escriba una nueva.
                """.formatted(VALIDITY_MINUTES, link));
        mailer.send(message);
    }

    private static boolean filled(String value) { return value != null && !value.isBlank(); }
}

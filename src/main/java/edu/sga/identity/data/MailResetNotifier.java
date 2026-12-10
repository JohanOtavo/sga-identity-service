package edu.sga.identity.data;

import edu.sga.identity.domain.ResetNotifier;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Component;

/** Entrega el enlace de restablecimiento por el correo institucional. */
@Component
public class MailResetNotifier implements ResetNotifier {
    private static final String DEFAULT_PUBLIC_URL = "http://localhost:8089";

    private final JavaMailSender mailer;

    public MailResetNotifier(JavaMailSender mailer) {
        this.mailer = mailer;
    }

    @Override
    public boolean configured() {
        return filled(System.getenv("SMTP_HOST")) && filled(System.getenv("SMTP_FROM"));
    }

    @Override
    public void sendResetLink(String recipient, String token, int validityMinutes) {
        String base = System.getenv().getOrDefault("APP_PUBLIC_URL", DEFAULT_PUBLIC_URL).replaceAll("/+$", "");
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
                """.formatted(validityMinutes, base + "/?reset=" + token));
        mailer.send(message);
    }

    private static boolean filled(String value) { return value != null && !value.isBlank(); }
}

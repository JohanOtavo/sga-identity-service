package edu.sga.identity.domain;

import java.util.ArrayList;
import java.util.List;

/** Anota los enlaces que se habrian enviado, en vez de mandar correo. */
public class RecordingResetNotifier implements ResetNotifier {
    /** Un envio: destinatario y token en claro. */
    public record Sent(String recipient, String token) {}

    public final List<Sent> sent = new ArrayList<>();
    public boolean configured = true;

    @Override
    public boolean configured() {
        return configured;
    }

    @Override
    public void sendResetLink(String recipient, String token, int validityMinutes) {
        sent.add(new Sent(recipient, token));
    }
}

package edu.sga.identity;

import edu.sga.identity.domain.PasswordHashes;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Component
class BootstrapAdminInitializer implements ApplicationRunner {
    private final JdbcTemplate jdbc;

    BootstrapAdminInitializer(JdbcTemplate jdbc) { this.jdbc = jdbc; }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        String email = System.getenv("BOOTSTRAP_ADMIN_EMAIL");
        String password = System.getenv("BOOTSTRAP_ADMIN_PASSWORD");
        String personId = System.getenv("BOOTSTRAP_ADMIN_PERSON_ID");
        if (email == null || password == null || personId == null || email.isBlank() || password.isBlank() || personId.isBlank()) return;

        String normalizedEmail = email.trim().toLowerCase();
        Integer found = jdbc.queryForObject("SELECT count(*) FROM account WHERE email = ?", Integer.class, normalizedEmail);
        if (found != null && found > 0) return;

        String salt = PasswordHashes.newSalt();
        jdbc.update("""
                INSERT INTO account(person_id, email, password_hash, password_salt, password_iterations, role, status, must_change_password)
                VALUES (?, ?, ?, ?, ?, 'ADMINISTRADOR', 'ACTIVO', TRUE)
                ON CONFLICT DO NOTHING
                """, personId.trim(), normalizedEmail,
                PasswordHashes.hash(password, salt, PasswordHashes.CURRENT_ITERATIONS), salt,
                PasswordHashes.CURRENT_ITERATIONS);
    }
}

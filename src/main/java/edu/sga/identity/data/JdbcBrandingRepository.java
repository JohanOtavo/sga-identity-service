package edu.sga.identity.data;

import edu.sga.identity.domain.BrandingRepository;
import edu.sga.identity.domain.BrandingSettings;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

/** Unica clase que conoce el esquema de institution_branding. */
@Repository
public class JdbcBrandingRepository implements BrandingRepository {
    private final JdbcTemplate jdbc;

    public JdbcBrandingRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public BrandingSettings current() {
        Map<String, Object> row = jdbc.queryForMap("""
                SELECT institution_name, logo_url, trim(primary_color) AS primary_color,
                    trim(accent_color) AS accent_color
                FROM institution_branding WHERE singleton = TRUE
                """);
        return new BrandingSettings((String) row.get("institution_name"), (String) row.get("logo_url"),
                (String) row.get("primary_color"), (String) row.get("accent_color"));
    }

    @Override
    public void save(BrandingSettings settings) {
        jdbc.update("""
                UPDATE institution_branding
                SET institution_name=?, logo_url=?, primary_color=?, accent_color=?, updated_at=now()
                WHERE singleton=TRUE
                """, settings.institutionName(), settings.logoUrl(), settings.primaryColor(), settings.accentColor());
    }
}

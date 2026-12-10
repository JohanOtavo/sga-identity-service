package edu.sga.identity.domain;

import edu.sga.identity.domain.IdentityException.Kind;
import org.springframework.stereotype.Service;

/** Reglas de la identidad visual institucional. */
@Service
public class BrandingService {
    private static final int MAX_NAME = 100;
    private static final int MAX_LOGO_URL = 500;
    /** Solo https o una ruta del propio sitio: un logo por http degradaria la pagina entera. */
    private static final String LOGO_PATTERN = "(?i)^(https://|/)[^\\s]*$";
    private static final String COLOR_PATTERN = "(?i)^#[0-9a-f]{6}$";

    private final BrandingRepository branding;

    public BrandingService(BrandingRepository branding) {
        this.branding = branding;
    }

    public BrandingSettings current() {
        return branding.current();
    }

    public BrandingSettings update(String rawName, String rawLogo, String primary, String accent) {
        String name = rawName == null ? "" : rawName.trim();
        String logo = rawLogo == null ? null : rawLogo.trim();
        boolean logoInvalid = logo != null && !logo.isEmpty() && (logo.length() > MAX_LOGO_URL || !logo.matches(LOGO_PATTERN));
        if (name.isEmpty() || name.length() > MAX_NAME || logoInvalid
                || primary == null || !primary.matches(COLOR_PATTERN)
                || accent == null || !accent.matches(COLOR_PATTERN)) {
            throw new IdentityException(Kind.VALIDATION, "VALIDATION_ERROR",
                    "Revisa el nombre, logo y colores institucionales.");
        }
        branding.save(new BrandingSettings(name, logo == null || logo.isEmpty() ? null : logo, primary, accent));
        return branding.current();
    }
}

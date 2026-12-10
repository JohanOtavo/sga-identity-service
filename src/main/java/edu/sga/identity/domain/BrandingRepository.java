package edu.sga.identity.domain;

/** Acceso a la identidad visual de la institucion. */
public interface BrandingRepository {
    BrandingSettings current();

    void save(BrandingSettings settings);
}

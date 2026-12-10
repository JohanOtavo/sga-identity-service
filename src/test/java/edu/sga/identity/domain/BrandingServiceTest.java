package edu.sga.identity.domain;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** Validacion de la identidad visual institucional. */
class BrandingServiceTest {
    private BrandingService branding;

    @BeforeEach
    void setUp() {
        branding = new BrandingService(new InMemoryBrandingRepository());
    }

    @Test
    @DisplayName("acepta nombre, logo https y colores en hexadecimal")
    void update_valoresValidos_guarda() {
        BrandingSettings saved = branding.update("  Institución SGA  ", "https://sga.edu.co/logo.png", "#1A2B3C", "#ffffff");

        assertThat(saved.institutionName()).isEqualTo("Institución SGA");
        assertThat(saved.logoUrl()).isEqualTo("https://sga.edu.co/logo.png");
        assertThat(saved.primaryColor()).isEqualTo("#1A2B3C");
    }

    @Test
    @DisplayName("acepta una ruta propia como logo y el logo vacio")
    void update_logoOpcional_guarda() {
        assertThat(branding.update("SGA", "/static/logo.svg", "#000000", "#ffffff").logoUrl())
                .isEqualTo("/static/logo.svg");
        assertThat(branding.update("SGA", "", "#000000", "#ffffff").logoUrl()).isNull();
        assertThat(branding.update("SGA", null, "#000000", "#ffffff").logoUrl()).isNull();
    }

    @Test
    @DisplayName("rechaza un logo por http: degradaria la pagina entera")
    void update_logoInseguro_rechaza() {
        assertThat(capture(() -> branding.update("SGA", "http://sga.edu.co/logo.png", "#000000", "#ffffff")).code())
                .isEqualTo("VALIDATION_ERROR");
    }

    @Test
    @DisplayName("rechaza nombre vacio y colores mal formados")
    void update_entradasInvalidas_rechaza() {
        assertThat(capture(() -> branding.update("   ", "", "#000000", "#ffffff")).code()).isEqualTo("VALIDATION_ERROR");
        assertThat(capture(() -> branding.update("SGA", "", "rojo", "#ffffff")).code()).isEqualTo("VALIDATION_ERROR");
        assertThat(capture(() -> branding.update("SGA", "", "#000", "#ffffff")).code()).isEqualTo("VALIDATION_ERROR");
        assertThat(capture(() -> branding.update("SGA", "", "#000000", null)).code()).isEqualTo("VALIDATION_ERROR");
    }

    private static IdentityException capture(Runnable action) {
        try {
            action.run();
        } catch (IdentityException exception) {
            return exception;
        }
        throw new AssertionError("Se esperaba un IdentityException y no se lanzo ninguno.");
    }

    /** Marca institucional en memoria. */
    private static final class InMemoryBrandingRepository implements BrandingRepository {
        private BrandingSettings settings = new BrandingSettings("SGA", null, "#123456", "#654321");

        @Override
        public BrandingSettings current() { return settings; }

        @Override
        public void save(BrandingSettings updated) { settings = updated; }
    }
}

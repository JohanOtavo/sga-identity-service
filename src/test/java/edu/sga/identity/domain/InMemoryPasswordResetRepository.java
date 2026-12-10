package edu.sga.identity.domain;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Enlaces de restablecimiento en memoria. */
public class InMemoryPasswordResetRepository implements PasswordResetRepository {
    /** Un enlace emitido: resumen del token, cuenta, vencimiento y si ya se consumio. */
    public record Link(String tokenHash, long accountId, OffsetDateTime expiresAt, boolean used) {}

    public final List<Link> links = new ArrayList<>();

    @Override
    public int requestsSince(long accountId, int minutes) {
        return (int) links.stream().filter(link -> link.accountId() == accountId).count();
    }

    @Override
    public void create(String tokenHash, long accountId, OffsetDateTime expiresAt) {
        links.add(new Link(tokenHash, accountId, expiresAt, false));
    }

    @Override
    public Optional<Long> claimAccountOfUsableToken(String tokenHash) {
        return links.stream()
                .filter(link -> link.tokenHash().equals(tokenHash) && !link.used()
                        && link.expiresAt().isAfter(OffsetDateTime.now()))
                .map(Link::accountId).findFirst();
    }

    @Override
    public void markAllPendingAsUsed(long accountId) {
        links.replaceAll(link -> link.accountId() == accountId && !link.used()
                ? new Link(link.tokenHash(), link.accountId(), link.expiresAt(), true) : link);
    }
}

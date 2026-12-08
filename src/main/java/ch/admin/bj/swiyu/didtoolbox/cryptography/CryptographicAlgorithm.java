package ch.admin.bj.swiyu.didtoolbox.cryptography;

import com.nimbusds.jose.JWSAlgorithm;

import java.util.Optional;

public enum CryptographicAlgorithm {
    ED25519("Ed25519"),
    P256("P-256");

    private final String name;

    CryptographicAlgorithm(String name) {
        this.name = name;
    }

    @Override
    public String toString() {
        return this.name;
    }

    /**
     * Converts the provided JWSAlgorithm into a CryptographicAlgorithm. Returns an empty optional if the algorithm is
     * not supported by the toolbox.
     * @param alg
     * @return
     */
    public static Optional<CryptographicAlgorithm> fromJWSAlgorithm(JWSAlgorithm alg) {
        return switch (alg.toString()) {
            case "Ed25519" -> Optional.of(CryptographicAlgorithm.ED25519);
            case "ES256" -> Optional.of(CryptographicAlgorithm.P256);
            default -> Optional.empty();
        };
    }
}

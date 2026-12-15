package ch.admin.bj.swiyu.didtoolbox.cryptography;

import ch.admin.bj.swiyu.didtoolbox.cryptography.primus.PrimusEd25519ProofOfPossessionJWSSignerImpl;
import ch.admin.bj.swiyu.didtoolbox.cryptography.primus.PrimusKeyStoreLoader;
import ch.admin.bj.swiyu.didtoolbox.cryptography.vc_data_integrity.VcDataIntegrityCryptographicSuite;
import ch.admin.bj.swiyu.didtoolbox.cryptography.vc_data_integrity.VcDataIntegrityCryptographicSuiteException;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.Ed25519Signer;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.util.Base64URL;
import org.bouncycastle.jcajce.interfaces.EdDSAPrivateKey;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.cert.CertificateException;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.EdECPrivateKey;
import java.util.Set;

/**
 * Built on top of both {@link VcDataIntegrityCryptographicSuite} and {@link JWSSigner},
 * its main purpose is describing the minimal requirements to meet in order to be able to sign PoP JWTs.
 * <p>
 * Its default signing ability comes from the base interface.
 */
public interface ProofOfPossessionJWSSigner extends JWSSigner {

    @Override
    default Set<JWSAlgorithm> supportedJWSAlgorithms() {
        return Set.of(this.getAlgorithm());
    }

    /**
     * Returns the KID intended to be stored in the header of the signed JWT as `kid`.
     *
     * @return
     */
    String getKid();

    /**
     * Returns the preferred algorithm to be used for signing.
     *
     * @return
     */
    JWSAlgorithm getAlgorithm();

    /**
     * Returns a {@link ProofOfPossessionJWSSigner} using the key material of the pem for signing.
     * Only P-256 and Ed25519 are supported.
     *
     * @param path to the PEM file containing a private key
     * @param kid  to be included in the JWT header
     * @return
     * @throws IOException                                if the file cannot be read
     * @throws JOSEException                              if the pem cannot be parsed to P-256
     * @throws VcDataIntegrityCryptographicSuiteException if the file cannot be parsed to Ed25519
     */
    static ProofOfPossessionJWSSigner of(Path path, String kid) throws IOException, VcDataIntegrityCryptographicSuiteException, JOSEException {
        try {
            var keyPair = PemUtils.parsePemKeyPair(Files.newBufferedReader(path));
            if (keyPair.getPublic() instanceof ECPublicKey) {
                return new EcP256ProofOfPossessionJWSSigner(keyPair, kid);
            }
        } catch (IllegalArgumentException ignore) {// NOPMD: try EdDsa as fallback
        }

        var signer = new EdDsaJcs2022JWSSigner(path);
        return of(signer, kid, JWSAlgorithm.Ed25519);
    }

    /**
     * Returns a {@link ProofOfPossessionJWSSigner} using the specified key from a Java KeyStore.
     * Only P-256 and Ed25519 are supported.
     *
     * @param kid key identifier
     * @param jksFile
     * @param password password for the keystore
     * @param alias to specify the key within the keystore
     * @param keyPassword password for accessing the key
     * @return
     * @throws IOException
     * @throws VcDataIntegrityCryptographicSuiteException
     * @throws KeyStoreException
     * @throws JOSEException
     */
    static ProofOfPossessionJWSSigner of(String kid, InputStream jksFile, String password, String alias, String keyPassword) throws IOException, VcDataIntegrityCryptographicSuiteException, KeyStoreException, JOSEException {
        try {
            var keyStore = KeyStore.getInstance("PKCS12"); // Can throw KeyStoreException
            char[] pass = null;
            if (password != null) {
                pass = password.toCharArray();
            }
                keyStore.load(jksFile, pass); // if keystore password is incorrect, the java.io.IOException is thrown

            boolean isKeyEntry;
            isKeyEntry = keyStore.isKeyEntry(alias); // Can throw KeyStoreException

            if (!isKeyEntry) {
                throw new IOException("The alias '%s' does not exist or does not identify a key-related entry.".formatted(alias));
            }

            PrivateKey key;
            if (password != null) {
                key = (PrivateKey) keyStore.getKey(alias, password.toCharArray()); // Can throw KeyStoreException
            } else {
                key = (PrivateKey) keyStore.getKey(alias, null); // Can throw KeyStoreException
            }

            return switch (key) {
                case ECPrivateKey ecPrivateKey -> {
                    var signer = new ECDSASigner(ecPrivateKey); // Can throw JOSEException
                    yield of(signer, kid, JWSAlgorithm.ES256);
                }
                case EdECPrivateKey ignored -> {
                    var signer = new EdDsaJcs2022JWSSigner(keyStore, alias, keyPassword);
                    yield of(signer, kid, JWSAlgorithm.Ed25519);
                }
                default -> throw new IllegalArgumentException("Provided key is not supported.");
            };
        } catch (NoSuchAlgorithmException | CertificateException | UnrecoverableKeyException e) {
            throw new VcDataIntegrityCryptographicSuiteException(e);
        }
    }

    /**
     * Relies on Securosys Primus HSM cluster as source for signing.
     *
     * @param primus   the HSM cluster
     * @param password to load the key
     * @param alias    of the key inside the HSM cluster
     * @param kid      of the key inside the JWT
     */
    static ProofOfPossessionJWSSigner of(PrimusKeyStoreLoader primus, String alias, char[] password, String kid) throws UnrecoverableEntryException, KeyStoreException, NoSuchAlgorithmException, KeyException, JOSEException {
        var pk = (ECPrivateKey) primus.loadKeyPair(alias, password).getPrivate();
        if (pk instanceof ECPrivateKey) {
            var signer = new ECDSASigner(pk);
            signer.getJCAContext().setProvider(primus.getKeyStore().getProvider());
            return of(signer, kid, JWSAlgorithm.ES256);
        } else {
            var signer = new PrimusEd25519ProofOfPossessionJWSSignerImpl(primus, alias, password, kid);
            return of(signer, kid, JWSAlgorithm.Ed25519);
        }
    }

    /**
     * Creates a ProofOfPosessionsJWSSigner using the provided signer, kid, and alg.
     *
     * @param signer
     * @param kid
     * @param alg
     * @return
     */
    static ProofOfPossessionJWSSigner of(JWSSigner signer, String kid, JWSAlgorithm alg) {
        return new ProofOfPossessionJWSSigner() {
            @Override
            public Base64URL sign(JWSHeader header, byte[] signingInput) throws JOSEException {
                return signer.sign(header, signingInput);
            }

            @Override
            public String getKid() {
                return kid;
            }

            @Override
            public JWSAlgorithm getAlgorithm() {
                return alg;
            }

            @Override
            public JCAContext getJCAContext() {
                return signer.getJCAContext();
            }
        };
    }

}

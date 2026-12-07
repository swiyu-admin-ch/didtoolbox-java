package ch.admin.bj.swiyu.didtoolbox.cryptography.primus;

import ch.admin.bj.swiyu.didtoolbox.cryptography.ProofOfPossessionJWSSigner;
import ch.admin.bj.swiyu.didtoolbox.pop.ProofOfPossessionCreator;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.util.Base64URL;

import java.security.*;
import java.util.Set;

/**
 * This {@link ProofOfPossessionJWSSigner} implementation builds on top of {@link PrimusEdDsaJcs2022VcDataIntegrityCryptographicSuite}
 * aiming at reusing the extensive key loading facilities from the base class.
 * <p>
 * To be used in conjunction with {@link ProofOfPossessionCreator#ProofOfPossessionCreator(ProofOfPossessionJWSSigner)}.
 */
public class PrimusEd25519ProofOfPossessionJWSSignerImpl extends PrimusEdDsaJcs2022VcDataIntegrityCryptographicSuite implements ProofOfPossessionJWSSigner {
    private final String kid;
    private final JCAContext jcaContext = new JCAContext();

    /**
     * @see PrimusEdDsaJcs2022VcDataIntegrityCryptographicSuite#PrimusEdDsaJcs2022VcDataIntegrityCryptographicSuite(PrimusKeyStoreLoader, String, char[])
     */
    public PrimusEd25519ProofOfPossessionJWSSignerImpl(PrimusKeyStoreLoader primus, String alias, char[] password, String kid)
            throws UnrecoverableEntryException, KeyStoreException, NoSuchAlgorithmException, KeyException {
        super(primus, alias, password);
        this.kid = kid;
    }

    public PrimusEd25519ProofOfPossessionJWSSignerImpl(KeyPair keyPair, String kid, PrimusKeyStoreLoader primus) {
        super(keyPair, primus);
        this.kid = kid;
    }

    @Override
    public String getKid() {
        return this.kid;
    }

    @Override
    public JWSAlgorithm getAlgorithm() {
        return JWSAlgorithm.Ed25519;
    }

    @Override
    public Set<JWSAlgorithm> supportedJWSAlgorithms() {
        return Set.of(this.getAlgorithm());
    }

    @Override
    public Base64URL sign(JWSHeader jwsHeader, byte[] bytes) throws JOSEException {
        return Base64URL.encode(super.generateSignature(bytes));
    }

    @Override
    public JCAContext getJCAContext() {
        return jcaContext;
    }
}

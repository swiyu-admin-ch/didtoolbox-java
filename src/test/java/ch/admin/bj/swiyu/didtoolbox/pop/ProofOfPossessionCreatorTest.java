package ch.admin.bj.swiyu.didtoolbox.pop;

import ch.admin.bj.swiyu.didtoolbox.cryptography.EcP256ProofOfPossessionJWSSigner;
import ch.admin.bj.swiyu.didtoolbox.cryptography.ProofOfPossessionJWSSigner;
import ch.admin.bj.swiyu.didtoolbox.did.AbstractUtilTestBase;
import ch.admin.bj.swiyu.didtoolbox.did.model.JsonWebKeyVerificationMethod;
import ch.admin.bj.swiyu.didtoolbox.did.model.VerificationMethod;
import ch.admin.bj.swiyu.didtoolbox.did.webvh.WebVerifiableHistoryCreator;
import ch.admin.bj.swiyu.didtoolbox.did.webvh.WebVerifiableHistoryDidLogMetaPeeker;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.URL;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@SuppressWarnings("PMD")
class ProofOfPossessionCreatorTest extends AbstractUtilTestBase {
    private static final Duration ONE_DAY_LONG = Duration.ofDays(1);

    @Test
    void create_withValidParameters_returnsValidJWT() throws Exception {
        var nonce = "test_nonce";

        var didLog = buildInitialWebVerifiableHistoryDidLogEntry(TEST_CRYPTO_SUITE);
        var didLogMeta = WebVerifiableHistoryDidLogMetaPeeker.peek(didLog);

        var crypto = ProofOfPossessionJWSSigner.of(Path.of("src/test/data/assert-key-01"), didLogMeta.getDidDoc().getId() + "#my-assert-key-01");
        var proofCreator = new ProofOfPossessionCreator(crypto);

        var pop = proofCreator.create(nonce, ONE_DAY_LONG);

        var header = pop.getHeader();
        assertEquals(JWSAlgorithm.ES256, pop.getHeader().getAlgorithm());
        assertTrue(didLog.contains(header.getKeyID()));

        var payload = pop.getPayload().toJSONObject();
        assertNotNull(payload.get("exp"));
        assertNotNull(payload.get("iat"));
        assertNull(payload.get("iss")); // iss should be ignored and not set
        assertNotNull(payload.get("nonce"));
        assertEquals(nonce, payload.get("nonce").toString());

        // verify proof
        assertDoesNotThrow(() -> new ProofOfPossessionVerifier(didLog).isValid(pop, nonce));
    }

    @Test
    void create_withEd25519_returnsValidJWT() throws Exception {
        var nonce = "test_nonce";

        var didLog = WebVerifiableHistoryCreator.builder(TEST_CRYPTO_SUITE)
                .assertionMethods(Set.of(VerificationMethod.ofPEMPath("assert01", Path.of("src/test/data/public.pem"))))
                .build().createDidLog(URL.of(new URI("https://identifier-reg.trust-infra.swiyu-int.admin.ch/api/v1/did/18fa7c77-9dd1-4e20-a147-fb1bec146085"), null));
        var didLogMeta = WebVerifiableHistoryDidLogMetaPeeker.peek(didLog);

        var crypto = ProofOfPossessionJWSSigner.of(Path.of("src/test/data/private.pem"), didLogMeta.getDidDoc().getId() + "#assert01");
        var proofCreator = new ProofOfPossessionCreator(crypto);

        var pop = assertDoesNotThrow(() -> proofCreator.create(nonce, ONE_DAY_LONG));

        var header = pop.getHeader();
        assertEquals(JWSAlgorithm.Ed25519, pop.getHeader().getAlgorithm());
        assertTrue(didLog.contains(header.getKeyID()));

        var payload = pop.getPayload().toJSONObject();
        assertNotNull(payload.get("exp"));
        assertNotNull(payload.get("iat"));
        assertNull(payload.get("iss")); // iss should be ignored and not set
        assertNotNull(payload.get("nonce"));
        assertEquals(nonce, payload.get("nonce").toString());

        // verify proof
        assertDoesNotThrow(() -> new ProofOfPossessionVerifier(didLog).isValid(pop, nonce));
    }

    @Test
    void create_withInvalidSigner_throwsProofOfPossessionCreatorException() throws Exception {
        var exceptionMessage = "mock exception";
        var nonce = "my_nonce";
        var signer = mock(ProofOfPossessionJWSSigner.class);
        when(signer.getAlgorithm()).thenReturn(JWSAlgorithm.Ed25519);
        when(signer.getKid()).thenReturn(TEST_POP_JWS_KID);
        when(signer.supportedJWSAlgorithms()).thenReturn(Set.of(JWSAlgorithm.Ed25519));
        when(signer.sign(any(), any())).thenThrow(new JOSEException(exceptionMessage));

        // create proof
        var creator = new ProofOfPossessionCreator(signer);
        var ex = assertThrowsExactly(ProofOfPossessionCreatorException.class, () -> creator.create(nonce, ONE_DAY_LONG));
        assertTrue(ex.getMessage().contains(exceptionMessage));
    }

    @Test
    void create_withoutDuration_throwsProofOfPossessionCreatorException() throws Exception {
        var nonce = "test_nonce";

        var didLog = buildInitialWebVerifiableHistoryDidLogEntry(TEST_CRYPTO_SUITE);
        var didLogMeta = WebVerifiableHistoryDidLogMetaPeeker.peek(didLog);

        var crypto = new EcP256ProofOfPossessionJWSSigner(Path.of("src/test/data/assert-key-01"), didLogMeta.getDidDoc().getId() + "#my-assert-key-01");
        var proofCreator = new ProofOfPossessionCreator(crypto);

        assertThrowsExactly(NullPointerException.class, () -> proofCreator.create(nonce, null));
    }

    @Test
    void create_withNonce_returnsJWTWithNullNonce() throws Exception {
        var didLog = buildInitialWebVerifiableHistoryDidLogEntry(TEST_CRYPTO_SUITE);
        var didLogMeta = WebVerifiableHistoryDidLogMetaPeeker.peek(didLog);

        var crypto = new EcP256ProofOfPossessionJWSSigner(Path.of("src/test/data/assert-key-01"), didLogMeta.getDidDoc().getId() + "#my-assert-key-01");
        var proofCreator = new ProofOfPossessionCreator(crypto);

        var pop = proofCreator.create(null, ONE_DAY_LONG);

        var header = pop.getHeader();
        assertEquals(JWSAlgorithm.ES256, pop.getHeader().getAlgorithm());
        assertTrue(didLog.contains(header.getKeyID()));

        var payload = pop.getPayload().toJSONObject();
        assertNull(payload.get("nonce"));
    }
}

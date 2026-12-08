package ch.admin.bj.swiyu.didtoolbox;

import ch.admin.bj.swiyu.didtoolbox.model.CryptographicAlgorithm;
import ch.admin.bj.swiyu.didtoolbox.model.VerificationMethod;
import ch.admin.bj.swiyu.didtoolbox.model.WebVerifiableHistoryDidLogMetaPeeker;
import ch.admin.bj.swiyu.didtoolbox.webvh.WebVerifiableHistoryCreator;
import ch.admin.eid.did_sidekicks.DidDoc;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.URL;
import java.nio.file.Path;
import java.text.ParseException;
import java.time.Duration;
import java.util.Arrays;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@SuppressWarnings("PMD")
class ProofOfPossessionVerifierTest extends AbstractUtilTestBase {
    private static final String NONCE = "example_nonce";
    private static final Duration ONE_DAY_LONG = Duration.ofDays(1);

    String didLog;
    DidDoc didDoc;
    ProofOfPossessionJWSSigner signer;

    @BeforeEach
    void setUp() {
        didLog = buildInitialWebVerifiableHistoryDidLogEntry(TEST_CRYPTO_SUITE);
        var didLogMeta = assertDoesNotThrow(() -> WebVerifiableHistoryDidLogMetaPeeker.peek(didLog));
        didDoc = didLogMeta.getDidDoc();
        signer = assertDoesNotThrow(() -> new EcP256ProofOfPossessionJWSSigner(Path.of("src/test/data/assert-key-01"), didLogMeta.getDidDoc().getId() + "#my-assert-key-01"));
    }

    @Test
    void testProofOfPossessionConstructor() {
        assertThrowsExactly(ProofOfPossessionVerifierException.class, () -> new ProofOfPossessionVerifier("invalid did log"));
        assertDoesNotThrow(() -> new ProofOfPossessionVerifier(didLog));
        assertDoesNotThrow(() -> new ProofOfPossessionVerifier(buildInitialTdwDidLogEntry(TEST_CRYPTO_SUITE)));
    }

    @Test
    void isValid_withCreatorCreatedPoP_returnsTrue() {
        // create proof
        var proof = assertDoesNotThrow(() -> new ProofOfPossessionCreator(signer).create(NONCE, ONE_DAY_LONG));

        var verifier = assertDoesNotThrow(() -> new ProofOfPossessionVerifier(didLog));
        assertTrue(verifier.isValid(proof, NONCE));
    }

    @Test
    void verify_withP256Key_doesNotThrow() {
        // create proof
        var proof = assertDoesNotThrow(() -> new ProofOfPossessionCreator(signer).create(NONCE, ONE_DAY_LONG));

        var verifier = assertDoesNotThrow(() -> new ProofOfPossessionVerifier(didLog));
        assertDoesNotThrow(() -> verifier.verify(proof, NONCE));
    }

    @Test
    void verify_withEd25519Key_doesNotThrow() {
        var didLog = assertDoesNotThrow(() -> WebVerifiableHistoryCreator.builder(TEST_CRYPTO_SUITE)
                .assertionMethods(Set.of(VerificationMethod.of("assert01", Path.of("src/test/data/public.pem"))))
                .build().createDidLog(URL.of(new URI("https://identifier-reg.trust-infra.swiyu-int.admin.ch/api/v1/did/18fa7c77-9dd1-4e20-a147-fb1bec146085"), null)));
        var didLogMeta = assertDoesNotThrow(() -> WebVerifiableHistoryDidLogMetaPeeker.peek(didLog));

        var crypto = assertDoesNotThrow(() -> ProofOfPossessionJWSSigner.of(Path.of("src/test/data/private.pem"), didLogMeta.getDidDoc().getId() + "#assert01"));
        var proofCreator = new ProofOfPossessionCreator(crypto);

        var pop = assertDoesNotThrow(() -> proofCreator.create(NONCE, ONE_DAY_LONG));

        var verifier = assertDoesNotThrow(() -> new ProofOfPossessionVerifier(didLog));
        assertDoesNotThrow(() -> verifier.verify(pop, NONCE));
        assertTrue(() -> verifier.isValid(pop, NONCE));
    }


    @Test
    void verify_KeyNotInDidLog() {
        signer = assertDoesNotThrow(() -> new EcP256ProofOfPossessionJWSSigner(Path.of("src/test/data/assert-key-01"), didDoc.getId() + "#my-assert-key-01-not-in-doc"));
        var proof = assertDoesNotThrow(() -> new ProofOfPossessionCreator(signer).create(NONCE, ONE_DAY_LONG));

        // for the purpose, you may also use EXAMPLE_POP_JWS_SIGNER_ANOTHER here, instead
        var verifier = assertDoesNotThrow(() -> new ProofOfPossessionVerifier(didLog)); // CAUTION: Using a whole other key

        var exc = assertThrowsExactly(ProofOfPossessionVerifierException.class, () -> verifier.verify(proof, NONCE));
        assertEquals(ProofOfPossessionVerifierException.ErrorCause.KEY_MISMATCH, exc.getErrorCause());
    }

    @Test
    void verify_expired_thenFailure() {
        var expiredJWT = assertDoesNotThrow(() -> SignedJWT.parse("eyJraWQiOiJkaWQ6d2Vidmg6UW1TbXJ0dVJMYm44R0JxeGIzekdiZlNpdFc0dUFYeVBWalhlVUJtcXJjS01iMTppZGVudGlmaWVyLXJlZy50cnVzdC1pbmZyYS5zd2l5dS1pbnQuYWRtaW4uY2g6YXBpOnYxOmRpZDoxOGZhN2M3Ny05ZGQxLTRlMjAtYTE0Ny1mYjFiZWMxNDYwODUjbXktYXNzZXJ0LWtleS0wMSIsImFsZyI6IkVTMjU2In0.eyJpc3MiOiJkaWQ6d2Vidmg6UW1TbXJ0dVJMYm44R0JxeGIzekdiZlNpdFc0dUFYeVBWalhlVUJtcXJjS01iMTppZGVudGlmaWVyLXJlZy50cnVzdC1pbmZyYS5zd2l5dS1pbnQuYWRtaW4uY2g6YXBpOnYxOmRpZDoxOGZhN2M3Ny05ZGQxLTRlMjAtYTE0Ny1mYjFiZWMxNDYwODUiLCJleHAiOjE3NzkxNzkyMzAsIm5vbmNlIjoibXlfbm9uY2UiLCJpYXQiOjE3NzkwOTI4MzB9.QZwCyPGcwHUJWUL_AJNaKRf_XJSZmJ1fVZx5L1yJwAY7meiLV4UIu-oHvcHQXz1FhFC003PCdAC07UgiAK66Ng"));
        var verifier = assertDoesNotThrow(() -> new ProofOfPossessionVerifier(buildInitialTdwDidLogEntry(TEST_CRYPTO_SUITE)));
        var e = assertThrowsExactly(ProofOfPossessionVerifierException.class, () -> verifier.verify(expiredJWT, "my_nonce"));
        assertEquals(ProofOfPossessionVerifierException.ErrorCause.EXPIRED, e.getErrorCause());
    }

    @Test
    void verify_nonceMismatch_thenFailure() {
        var nonce = "bar";

        // create proof
        var proof = assertDoesNotThrow(() -> new ProofOfPossessionCreator(signer).create(nonce, ONE_DAY_LONG));
        var verifier = assertDoesNotThrow(() -> new ProofOfPossessionVerifier(didLog));

        var exc = assertThrowsExactly(ProofOfPossessionVerifierException.class, () -> verifier.verify(proof, NONCE));
        assertEquals(ProofOfPossessionVerifierException.ErrorCause.INVALID_NONCE, exc.getErrorCause());
    }

    @Test
    void verify_unsupportedAlgorithm_thenFailure() {
        // JWT placeholder from https://www.jwt.io/ using HS256
        var jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiYWRtaW4iOnRydWUsImlhdCI6MTUxNjIzOTAyMn0.KMUFsIDTnFmyG3nMiGM6H9FNFUROf3wh7SmqJp-QV30";
        var signedJWT = assertDoesNotThrow(() -> SignedJWT.parse(jwt));
        var verifier = assertDoesNotThrow(() -> new ProofOfPossessionVerifier(didLog));

        var exc = assertThrowsExactly(ProofOfPossessionVerifierException.class, () -> verifier.verify(signedJWT, NONCE));
        assertEquals(ProofOfPossessionVerifierException.ErrorCause.UNSUPPORTED_ALGORITHM, exc.getErrorCause());
    }

    @Test
    void verify_unparsableJWT_throwsProofOfPossessionVerifierException() throws ParseException {
        var jwt = mock(SignedJWT.class);
        var header = mock(JWSHeader.class);

        when(jwt.getHeader()).thenReturn(header);
        when(header.getAlgorithm()).thenReturn(JWSAlgorithm.Ed25519);
        when(jwt.getJWTClaimsSet()).thenThrow(new ParseException("mock exception", 1));

        var verifier = assertDoesNotThrow(() -> new ProofOfPossessionVerifier(didLog));
        var exc = assertThrowsExactly(ProofOfPossessionVerifierException.class, () -> verifier.verify(jwt, NONCE));
        assertEquals(ProofOfPossessionVerifierException.ErrorCause.UNPARSABLE, exc.getErrorCause());
    }

    @Test
    void verify_getNonceThrowsException_throwsProofOfPossessionVerifierException() throws ParseException {
        var jwt = mock(SignedJWT.class);
        var header = mock(JWSHeader.class);
        var claims = mock(JWTClaimsSet.class);

        when(jwt.getHeader()).thenReturn(header);
        when(header.getAlgorithm()).thenReturn(JWSAlgorithm.Ed25519);
        when(jwt.getJWTClaimsSet()).thenReturn(claims);
        when(claims.getStringClaim("nonce")).thenThrow(new ParseException("mock exception", 1));

        var verifier = assertDoesNotThrow(() -> new ProofOfPossessionVerifier(didLog));
        var exc = assertThrowsExactly(ProofOfPossessionVerifierException.class, () -> verifier.verify(jwt, NONCE));
        assertEquals(ProofOfPossessionVerifierException.ErrorCause.UNPARSABLE, exc.getErrorCause());
    }

    @Test
    void verify_noClaimset_throwsProofOfPosessionVerifierException() throws ParseException {
        var jwt = mock(SignedJWT.class);
        var header = mock(JWSHeader.class);

        when(jwt.getHeader()).thenReturn(header);
        when(header.getAlgorithm()).thenReturn(JWSAlgorithm.Ed25519);
        when(jwt.getJWTClaimsSet()).thenThrow(new ParseException("mock exception", 1));

        var verifier = assertDoesNotThrow(() -> new ProofOfPossessionVerifier(didLog));
        var exc = assertThrowsExactly(ProofOfPossessionVerifierException.class, () -> verifier.verify(jwt, NONCE));
        assertEquals(ProofOfPossessionVerifierException.ErrorCause.UNPARSABLE, exc.getErrorCause());
    }
}

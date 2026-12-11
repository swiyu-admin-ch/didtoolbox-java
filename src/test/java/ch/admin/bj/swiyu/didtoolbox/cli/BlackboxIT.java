package ch.admin.bj.swiyu.didtoolbox.cli;

import ch.admin.bj.swiyu.didtoolbox.did.webvh.WebVerifiableHistory;
import ch.admin.bj.swiyu.didtoolbox.did.webvh.WebVerifiableHistoryException;
import ch.admin.bj.swiyu.didtoolbox.pop.ProofOfPossessionVerifierException;
import com.beust.jcommander.internal.DefaultConsole;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests treating the toolbox as a blackbox, running cli commands
 */
class BlackboxIT {

    /**
     * Creates and verifies a proof of possession by first creating a did log.
     * Commands reflect the ones from the README.md
     *
     * @param tempDir temporary directory to store the did log file
     */
    @Test
    void createAndVerifyPoP_thenSuccess(@TempDir Path tempDir) throws Exception {
        var nonce = "nonce";
        var cliOutput = new ByteArrayOutputStream();
        var main = new Main(new DefaultConsole(new PrintStream(cliOutput)));

        // create did
        var argsCreateDidLog = new String[]{"create", "-u", "https://example.com", "-s", "./src/test/data/private.pem", "-v", "./src/test/data/public.pem", "-a", "assert-key-01,./src/test/data/assert-key-01.pub", "-t", "auth-key-01,./src/test/data/public.pem"};
        assertEquals(0, main.run(argsCreateDidLog));
        var didLog = cliOutput.toString();
        cliOutput.reset();

        // store did in file
        var didLogFilePath = tempDir + "/didlog.jsonl";
        try (var writer = new PrintWriter(didLogFilePath, StandardCharsets.UTF_8)) {
            writer.write(didLog);
        }

        // Create and verify PoP with P-256 key
        var didDoc = WebVerifiableHistory.resolveLog(didLog).getDidDoc();
        var argsCreatePoP = new String[]{"create-pop", "-d", didLogFilePath, "-k", didDoc.getId() + "#assert-key-01", "-s", "./src/test/data/assert-key-01", "-n", nonce};
        assertEquals(0, main.run(argsCreatePoP));
        var jwt = cliOutput.toString();
        cliOutput.reset();
        // verify proof of possession
        var argsVerifyPoP = new String[]{"verify-pop", "-d", didLogFilePath, "-n", nonce, "-j", jwt};
        assertEquals(0, main.run(argsVerifyPoP));
        var out = cliOutput.toString();
        assertTrue(out.contains("JWT is valid"));
        cliOutput.reset();

        // Create and verify PoP with Ed25519 key
        var argsCreatePoPEdKey = new String[]{"create-pop", "-d", didLogFilePath, "-k", didDoc.getId() + "#auth-key-01", "-s", "./src/test/data/private.pem", "-n", nonce};
        assertEquals(0, main.run(argsCreatePoPEdKey));
        jwt = cliOutput.toString();
        cliOutput.reset();
        // verify proof of possession
        argsVerifyPoP = new String[]{"verify-pop", "-d", didLogFilePath, "-n", nonce, "-j", jwt};
        assertEquals(0, main.run(argsVerifyPoP));
        out = cliOutput.toString();
        assertTrue(out.contains("JWT is valid"));
        cliOutput.reset();
    }

    /**
     * Creates, updates and deactivates a did log, ensuring common did operations work.
     *
     * @param tempDir temporary directory to store the did log files
     */
    @Test
    void createUpdateAndDeactivateDidLog_thenFailUpdate(@TempDir Path tempDir) throws Exception {
        var cliOutput = new ByteArrayOutputStream();
        var main = new Main(new DefaultConsole(new PrintStream(cliOutput)));

        // create did
        var argsCreateDidLog = new String[]{"create", "-u", "https://example.com", "-s", "./src/test/data/private.pem", "-v", "./src/test/data/public.pem", "-a", "assert-key-01,./src/test/data/assert-key-01.pub", "-t", "auth-key-01,./src/test/data/auth-key-01.pub"};
        assertEquals(0, main.run(argsCreateDidLog));
        var didLog = cliOutput.toString();
        cliOutput.reset();

        // assert did doc contains keys
        var didDoc = WebVerifiableHistory.resolveLog(didLog).getDidDoc();
        assertNotNull(didDoc.getKeyByMethodId(didDoc.getId() + "#auth-key-01"));
        assertNotNull(didDoc.getKeyByMethodId(didDoc.getId() + "#assert-key-01"));

        // store did in file
        var didLogFilePathV1 = tempDir.toString() + "/didlogV1.jsonl";
        try (var writer = new PrintWriter(didLogFilePathV1, StandardCharsets.UTF_8)) {
            writer.write(didLog);
        }

        // update did
        var updateDidLog = new String[]{"update", "-d", didLogFilePathV1, "-s", "./src/test/data/private.pem", "-v", "./src/test/data/public.pem", "-a", "assert-key-02,./src/test/data/assert-key-01.pub", "-t", "auth-key-02,./src/test/data/auth-key-01.pub"};
        assertEquals(0, main.run(updateDidLog));
        didLog = cliOutput.toString();
        cliOutput.reset();

        // assert did doc contains updated keys
        didDoc = WebVerifiableHistory.resolveLog(didLog).getDidDoc();
        assertNotNull(didDoc.getKeyByMethodId(didDoc.getId() + "#auth-key-02"));
        assertNotNull(didDoc.getKeyByMethodId(didDoc.getId() + "#assert-key-02"));

        var didLogFilePathV2 = tempDir + "/didlogV2.jsonl";
        try (var writer = new PrintWriter(didLogFilePathV2, StandardCharsets.UTF_8)) {
            writer.write(didLog);
        }

        // deactivate did log
        var deactivateDidLog = new String[]{"deactivate", "-d", didLogFilePathV2, "-s", "./src/test/data/private.pem"};
        assertEquals(0, main.run(deactivateDidLog));
        didLog = cliOutput.toString();
        cliOutput.reset();

        final var finalDidLog = didLog;
        assertThrows(WebVerifiableHistoryException.class, () -> WebVerifiableHistory.resolveLog(finalDidLog));
    }

    /**
     * Verifies a proof of possession against a wrong nonce, expecting the cause chain to be printed only if verbose.
     *
     * @param verbose whether to supply the --verbose flag
     * @param tempDir temporary directory to store the did log file
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void verifyPoPWithWrongNonce_thenFail(boolean verbose, @TempDir Path tempDir) throws Exception {
        var cliOutput = new ByteArrayOutputStream();
        var main = new Main(new DefaultConsole(new PrintStream(cliOutput)));

        // create did
        var argsCreateDidLog = new String[]{"create", "-u", "https://example.com", "-s", "./src/test/data/private.pem", "-v", "./src/test/data/public.pem", "-a", "assert-key-01,./src/test/data/assert-key-01.pub", "-t", "auth-key-01,./src/test/data/auth-key-01.pub"};
        assertEquals(0, main.run(argsCreateDidLog));
        var didLog = cliOutput.toString();
        cliOutput.reset();

        // store did in file
        var didLogFilePath = tempDir + "/didlog.jsonl";
        try (var writer = new PrintWriter(didLogFilePath, StandardCharsets.UTF_8)) {
            writer.write(didLog);
        }

        // create proof of possession
        var didDoc = WebVerifiableHistory.resolveLog(didLog).getDidDoc();
        var argsCreatePoP = new String[]{"create-pop", "-d", didLogFilePath, "-k", didDoc.getId() + "#assert-key-01", "-s", "./src/test/data/assert-key-01", "-n", "nonce"};
        assertEquals(0, main.run(argsCreatePoP));
        var jwt = cliOutput.toString();
        cliOutput.reset();

        // verify proof of possession against a wrong nonce
        var argsVerifyPoP = verbose
                ? new String[]{"verify-pop", "-d", didLogFilePath, "-n", "wrong", "-j", jwt, "--verbose"}
                : new String[]{"verify-pop", "-d", didLogFilePath, "-n", "wrong", "-j", jwt};
        assertEquals(ExitCode.CRYPTO_VERIFICATION.code(), main.run(argsVerifyPoP));
        var out = cliOutput.toString();
        assertTrue(out.contains("Provided JWT is invalid"));
        assertEquals(verbose, out.contains("Caused by: " + ProofOfPossessionVerifierException.class.getName()));
        assertEquals(verbose, out.contains("Stack trace:"));
    }

    @Test
    void updateDidLogWithConflictingFlags_thenUsageError(@TempDir Path tempDir) throws Exception {
        var cliOutput = new ByteArrayOutputStream();
        var main = new Main(new DefaultConsole(new PrintStream(cliOutput)));

        var argsCreateDidLog = new String[]{"create", "-u", "https://example.com", "-s", "./src/test/data/private.pem", "-v", "./src/test/data/public.pem", "-a", "assert-key-01,./src/test/data/assert-key-01.pub", "-t", "auth-key-01,./src/test/data/auth-key-01.pub"};
        assertEquals(0, main.run(argsCreateDidLog));
        var didLogFilePath = tempDir + "/didlog.jsonl";
        try (var writer = new PrintWriter(didLogFilePath, StandardCharsets.UTF_8)) {
            writer.write(cliOutput.toString());
        }
        cliOutput.reset();

        var argsUpdateDidLog = new String[]{"update", "-d", didLogFilePath, "-s", "./src/test/data/private.pem", "-a", "assert-key-01,./src/test/data/assert-key-01.pub", "-t", "auth-key-01,./src/test/data/auth-key-01.pub", "--generate-new-verifying-key", "--generate-next-verifying-key"};
        assertEquals(ExitCode.USAGE.code(), main.run(argsUpdateDidLog));
        assertTrue(cliOutput.toString().contains("Not allowed to use the both flags"));
    }

    @Test
    void verifyPoPWithTamperedSignature_thenCryptoVerificationError(@TempDir Path tempDir) throws Exception {
        var cliOutput = new ByteArrayOutputStream();
        var main = new Main(new DefaultConsole(new PrintStream(cliOutput)));

        var argsCreateDidLog = new String[]{"create", "-u", "https://example.com", "-s", "./src/test/data/private.pem", "-v", "./src/test/data/public.pem", "-a", "assert-key-01,./src/test/data/assert-key-01.pub", "-t", "auth-key-01,./src/test/data/auth-key-01.pub"};
        assertEquals(0, main.run(argsCreateDidLog));
        var didLog = cliOutput.toString();
        cliOutput.reset();
        var didLogFilePath = tempDir + "/didlog.jsonl";
        try (var writer = new PrintWriter(didLogFilePath, StandardCharsets.UTF_8)) {
            writer.write(didLog);
        }

        var didDoc = WebVerifiableHistory.resolveLog(didLog).getDidDoc();
        var argsCreatePoP = new String[]{"create-pop", "-d", didLogFilePath, "-k", didDoc.getId() + "#assert-key-01", "-s", "./src/test/data/assert-key-01", "-n", "nonce"};
        assertEquals(0, main.run(argsCreatePoP));
        var jwt = cliOutput.toString().trim();
        cliOutput.reset();

        // keep header and payload, but replace the signature with a bogus one
        var tamperedJwt = jwt.substring(0, jwt.lastIndexOf('.') + 1) + "A".repeat(86);

        var argsVerifyPoP = new String[]{"verify-pop", "-d", didLogFilePath, "-n", "nonce", "-j", tamperedJwt};
        assertEquals(ExitCode.CRYPTO_VERIFICATION.code(), main.run(argsVerifyPoP));
        assertTrue(cliOutput.toString().contains("Provided JWT is invalid"));
    }

    @Test
    void createDidAndPopWithJavaKeyStore_thenSuccess(@TempDir Path tempDir) throws Exception {
        var nonce = "nonce";
        var cliOutput = new ByteArrayOutputStream();
        var main = new Main(new DefaultConsole(new PrintStream(cliOutput)));

        /*
        The keys for the java keystore can be created and extracted with the following commands:
        ```sh
        # P-256 key
        keytool -genkeypair -alias p256 -keyalg EC -keysize 256 -sigalg SHA256withECDSA -validity 365 -storetype JKS -keystore mykeystore.jks -storepass changeit
        keytool -exportcert -alias p256 -keystore mykeystore.jks -rfc -file p256.tmp -storepass changeit
        openssl x509 -pubkey -noout -in p256.tmp > p256.pem

        # Ed25519 key
        keytool -genkeypair -alias ed25519 -keyalg Ed25519 -keysize 255 -sigalg Ed25519 -validity 365 -storetype JKS -keystore mykeystore.jks -storepass changeit
        keytool -exportcert -alias ed25519 -keystore mykeystore.jks -rfc -file ed25519.tmp -storepass changeit
        openssl x509 -pubkey -noout -in ed25519.tmp > ed25519.pem
        ```sh
         */
        // Create new DID Log to be used in later commands
        var argsCreateDidLog = new String[]{
                "create", "-u", "https://identifier-reg.trust-infra.swiyu-int.admin.ch/api/v1/did/b1f6e3e0-bae2-4945-b147-8e418b3f5618",
                "-s", "./src/test/data/private.pem", "-v", "./src/test/data/public.pem",
                "-a", "assert-key-01,./src/test/data/p256.pem",
                "-t", "auth-key-01,./src/test/data/ed25519.pem"};
        var res = main.run(argsCreateDidLog);
        var didLog = cliOutput.toString();
        assertEquals(0, res);
        cliOutput.reset();
        var didLogFilePath = tempDir + "/didlog.jsonl";
        try (var writer = new PrintWriter(didLogFilePath, StandardCharsets.UTF_8)) {
            writer.write(didLog);
        }

        // create and verify a p256 and ed25519 key
        for (var key : List.of(new String[]{"p256", "assert-key-01"}, new String[]{"ed25519", "auth-key-01"})) {
            var didDoc = WebVerifiableHistory.resolveLog(didLog).getDidDoc();
            var argsCreatePoP = new String[]{
                    "create-pop", "-d", didLogFilePath,
                    "-k", didDoc.getId() + "#" + key[1],
                    "-j", "./src/test/data/mykeystore.jks", "--jks-password", "changeit", "--jks-alias", key[0],
                    "-n", nonce};
            assertEquals(0, main.run(argsCreatePoP));
            var jwt = cliOutput.toString();
            cliOutput.reset();
            // verify proof of possession
            var argsVerifyPoP = new String[]{"verify-pop", "-d", didLogFilePath, "-n", nonce, "-j", jwt};
            assertEquals(0, main.run(argsVerifyPoP));
            var out = cliOutput.toString();
            assertTrue(out.contains("JWT is valid"));
            cliOutput.reset();
        }
    }

    private static Stream<Arguments> failingArgs() {
        return Stream.of(
                Arguments.of(ExitCode.USAGE, new String[]{}),
                Arguments.of(ExitCode.USAGE, new String[]{"create", "--unknown"}),
                Arguments.of(ExitCode.IO_ENVIRONMENT, new String[]{"create", "-u", "https://example.com", "-s", "./src/test/data/non-existent.pem", "-v", "./src/test/data/public.pem"}),
                Arguments.of(ExitCode.IO_ENVIRONMENT, new String[]{"create", "-u", "https://example.com", "-s", "./src/test/data/private.pem", "-v", "./src/test/data/public.pem", "-a", "assert-key-01,./src/test/data/non-existent.pub"}),
                Arguments.of(ExitCode.IO_ENVIRONMENT, new String[]{"create", "-u", "https://example.com", "-s", "./src/test/data/private.pem", "-v", "./src/test/data/public.pem", "-t", "auth-key-01,./src/test/data/non-existent.pub"}),
                Arguments.of(ExitCode.IO_ENVIRONMENT, new String[]{"create", "-u", "https://example.com", "-j", "./src/test/data/non-existent.jks", "--jks-alias", "alias"}),
                Arguments.of(ExitCode.IO_ENVIRONMENT, new String[]{"create", "-u", "https://example.com", "-p", "./src/test/data/non-existent.properties", "-q", "alias"}),
                Arguments.of(ExitCode.IO_ENVIRONMENT, new String[]{"update", "-d", "./src/test/data/non-existent.jsonl", "-s", "./src/test/data/private.pem"}),
                Arguments.of(ExitCode.CRYPTO_VERIFICATION, new String[]{"create", "-u", "https://example.com", "-s", "./src/test/data/README.md", "-v", "./src/test/data/public.pem"})
        );
    }

    @ParameterizedTest
    @MethodSource("failingArgs")
    void runWithInvalidArgs_thenExitCode(ExitCode expected, String[] args) {
        var main = new Main(new DefaultConsole(new PrintStream(new ByteArrayOutputStream())));
        assertEquals(expected.code(), main.run(args));
    }
}
package ch.admin.bj.swiyu.didtoolbox;

import ch.admin.bj.swiyu.didtoolbox.model.DidLogMetaPeekerException;
import ch.admin.bj.swiyu.didtoolbox.model.WebVerifiableHistoryDidLogMetaPeeker;
import com.beust.jcommander.internal.DefaultConsole;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests treating the toolbox as a blackbox, running cli commands
 */
class BlackboxIT {

    /**
     * Creates and verifies 2 proof of possessions (P-256 & Ed25519) by first creating a did log.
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
        var didDoc = WebVerifiableHistoryDidLogMetaPeeker.peek(didLog).getDidDoc(); // assume a did:webvh log
        didDoc.getId();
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
     * Creates and verifies a proof of possession by first creating a did log.
     * Commands reflect the ones from the README.md
     *
     * @param tempDir temporary directory to store the did log file
     */
    @Test
    void createAndVerifyPoPWithEd25519_thenSuccess(@TempDir Path tempDir) throws Exception {
        var nonce = "nonce";
        var cliOutput = new ByteArrayOutputStream();
        var main = new Main(new DefaultConsole(new PrintStream(cliOutput)));

        // create did
        var argsCreateDidLog = new String[]{"create", "-u", "https://example.com", "-s", "./src/test/data/private.pem", "-v", "./src/test/data/public.pem", "-a", "assert-key-01,./src/test/data/public.pem", "-t", "auth-key-01,./src/test/data/auth-key-01.pub"};
        assertEquals(0, main.run(argsCreateDidLog));
        var didLog = cliOutput.toString();
        cliOutput.reset();

        // store did in file
        var didLogFilePath = tempDir + "/didlog.jsonl";
        try (var writer = new PrintWriter(didLogFilePath, StandardCharsets.UTF_8)) {
            writer.write(didLog);
        }

        // create proof of possession
        var didDoc = WebVerifiableHistoryDidLogMetaPeeker.peek(didLog).getDidDoc(); // assume a did:webvh log
        didDoc.getId();
        var argsCreatePoP = new String[]{"create-pop", "-d", didLogFilePath, "-k", didDoc.getId() + "#assert-key-01", "-s", "./src/test/data/assert-key-01", "-n", nonce};
        assertEquals(0, main.run(argsCreatePoP));
        var jwt = cliOutput.toString();
        cliOutput.reset();

        // verify proof of possession
        var argsVerifyPoP = new String[]{"verify-pop", "-d", didLogFilePath, "-n", nonce, "-j", jwt};
        assertEquals(0, main.run(argsVerifyPoP));
        var out = cliOutput.toString();
        assertTrue(out.contains("JWT is valid"));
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
        var didDoc = WebVerifiableHistoryDidLogMetaPeeker.peek(didLog).getDidDoc();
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
        didDoc = WebVerifiableHistoryDidLogMetaPeeker.peek(didLog).getDidDoc();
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
        assertThrows(DidLogMetaPeekerException.class, () -> WebVerifiableHistoryDidLogMetaPeeker.peek(finalDidLog));
    }
}
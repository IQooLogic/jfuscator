package rs.in.devlabs.obfuscator;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ObfuscatorTest {

    private static final byte[] PASSPHRASE = "testPassphrase123".getBytes(StandardCharsets.UTF_8);
    /** Argon2id at the minimum cost, so the tests run fast. */
    private static final String FAST_KDF = "argon2id,m=19456,t=1,p=1";

    private static ObfuscatorConfig.Builder fast() {
        return ObfuscatorConfig.builder().withArgon2id(Obfuscator.MIN_ARGON2ID_MEMORY_KIB, 1, 1);
    }

    private static Obfuscator fastObfuscator() {
        return new Obfuscator(PASSPHRASE, fast().build());
    }

    private static byte[] key(int fill) {
        byte[] key = new byte[Obfuscator.KEY_SIZE];
        Arrays.fill(key, (byte) fill);
        return key;
    }

    private static String[] fields(String obfuscated, String separator) {
        assertTrue(obfuscated.startsWith(separator), "expected a leading separator");
        return Obfuscator.splitLiteral(obfuscated.substring(separator.length()), separator);
    }

    private static ObfuscatorException.Kind unobfuscateError(Obfuscator o, String input) {
        return assertThrows(ObfuscatorException.class, () -> o.unobfuscate(input)).getKind();
    }

    // ---- round trips ----

    @Test
    void defaultConfigWritesArgon2idO2() throws ObfuscatorException {
        Obfuscator o = new Obfuscator(PASSPHRASE);
        String obfuscated = o.obfuscate("Hello, World!");

        String[] f = fields(obfuscated, "$");
        assertEquals(5, f.length);
        assertEquals("o2", f[0]);
        assertEquals("argon2id,m=65536,t=3,p=4", f[1]);
        assertEquals(16, Base64.getDecoder().decode(f[2]).length);
        assertEquals(12, Base64.getDecoder().decode(f[3]).length);
        assertEquals("Hello, World!", o.unobfuscate(obfuscated));
    }

    @ParameterizedTest
    @MethodSource("variousInputs")
    void roundTripVariousInputs(String input) throws ObfuscatorException {
        Obfuscator o = fastObfuscator();
        assertEquals(input, o.unobfuscate(o.obfuscate(input)));
    }

    private static Stream<Arguments> variousInputs() {
        return Stream.of(
                Arguments.of(""),
                Arguments.of("Simple text"),
                Arguments.of("Special chars: !@#$%^&*()"),
                Arguments.of("Unicode: 你好，世界！ 🔐"),
                Arguments.of("$o2$looks$like$a$header$"),
                Arguments.of("Very long text that is more than just a few words and contains multiple sentences. "
                        + "It also has some numbers 12345 and special characters !@#$%.")
        );
    }

    @Test
    void emptyPlaintextGivesTagOnlyCiphertext() throws ObfuscatorException {
        String[] f = fields(fastObfuscator().obfuscate(""), "$");
        assertEquals(16, Base64.getDecoder().decode(f[4]).length);
    }

    @Test
    void outputIsRandomized() throws ObfuscatorException {
        Obfuscator o = fastObfuscator();
        assertNotEquals(o.obfuscate("Same input text"), o.obfuscate("Same input text"));
    }

    @Test
    void customSaltLength() throws ObfuscatorException {
        Obfuscator o = new Obfuscator(PASSPHRASE, fast().withSaltLength(32).build());
        String obfuscated = o.obfuscate("Test text");
        assertEquals(32, Base64.getDecoder().decode(fields(obfuscated, "$")[2]).length);
        assertEquals("Test text", o.unobfuscate(obfuscated));
    }

    @ParameterizedTest
    @ValueSource(strings = {"#", "::", "|", "%", "~~", "é"})
    void customSeparator(String separator) throws ObfuscatorException {
        Obfuscator o = new Obfuscator(PASSPHRASE, fast().withSeparator(separator).build());
        String input = "text with " + separator + " inside";
        String obfuscated = o.obfuscate(input);

        assertEquals(5, fields(obfuscated, separator).length);
        assertEquals(input, o.unobfuscate(obfuscated));
    }

    @Test
    void sameStringWithOtherSeparatorDecrypts() throws ObfuscatorException {
        // The additional data does not contain the separator.
        Obfuscator dollar = fastObfuscator();
        Obfuscator hash = new Obfuscator(PASSPHRASE, fast().withSeparator("#").build());
        String obfuscated = dollar.obfuscate("secret");
        assertEquals("secret", hash.unobfuscate(obfuscated.replace("$", "#")));
    }

    @Test
    void pbkdf2RoundTrip() throws ObfuscatorException {
        Obfuscator o = new Obfuscator(PASSPHRASE, ObfuscatorConfig.builder()
                .withPBKDF2(Obfuscator.DEFAULT_PBKDF2_ITERATIONS).build());
        String obfuscated = o.obfuscate("fips");
        assertEquals("pbkdf2-sha256,i=600000", fields(obfuscated, "$")[1]);
        assertEquals("fips", o.unobfuscate(obfuscated));
    }

    @Test
    void keyModeRoundTrip() throws ObfuscatorException {
        Obfuscator o = Obfuscator.newWithKey(key(7));
        String obfuscated = o.obfuscate("api-key");
        assertEquals("hkdf-sha256", fields(obfuscated, "$")[1]);
        assertEquals("api-key", o.unobfuscate(obfuscated));
    }

    @Test
    void nonUtf8PassphraseBytesAreUsedRaw() throws ObfuscatorException {
        byte[] raw = {(byte) 0xff, (byte) 0xfe, 0x00, 0x41};
        byte[] other = {(byte) 0xfd, (byte) 0xfe, 0x00, 0x41}; // same after a lossy UTF-8 decode
        Obfuscator o = new Obfuscator(raw, fast().build());
        String obfuscated = o.obfuscate("x");
        assertEquals("x", o.unobfuscate(obfuscated));
        assertEquals(ObfuscatorException.Kind.DECRYPT_FAILED,
                unobfuscateError(new Obfuscator(other, fast().build()), obfuscated));
    }

    // ---- read errors ----

    @Test
    void wrongPassphrase() throws ObfuscatorException {
        String obfuscated = fastObfuscator().obfuscate("Secret message");
        Obfuscator wrong = new Obfuscator("wrongPassphrase".getBytes(StandardCharsets.UTF_8), fast().build());
        assertEquals(ObfuscatorException.Kind.DECRYPT_FAILED, unobfuscateError(wrong, obfuscated));
    }

    @Test
    void wrongKey() throws ObfuscatorException {
        String obfuscated = Obfuscator.newWithKey(key(1)).obfuscate("x");
        assertEquals(ObfuscatorException.Kind.DECRYPT_FAILED, unobfuscateError(Obfuscator.newWithKey(key(2)), obfuscated));
    }

    @Test
    void secretKindMismatchBothWays() throws ObfuscatorException {
        String fromKey = Obfuscator.newWithKey(key(1)).obfuscate("x");
        String fromPassphrase = fastObfuscator().obfuscate("x");
        assertEquals(ObfuscatorException.Kind.SECRET_MISMATCH, unobfuscateError(fastObfuscator(), fromKey));
        assertEquals(ObfuscatorException.Kind.SECRET_MISMATCH,
                unobfuscateError(Obfuscator.newWithKey(key(1)), fromPassphrase));
    }

    @Test
    void trailingEmptyFieldIsCounted() throws ObfuscatorException {
        // String.split would drop the trailing empty field and accept this string.
        Obfuscator o = fastObfuscator();
        assertEquals(ObfuscatorException.Kind.INVALID_STRING, unobfuscateError(o, o.obfuscate("x") + "$"));
    }

    @Test
    void unpaddedBase64IsRejected() throws ObfuscatorException {
        // Java's decoder accepts missing padding; the Go reference does not.
        Obfuscator o = fastObfuscator();
        String[] f = fields(o.obfuscate("x"), "$");
        assertTrue(f[2].endsWith("=="), "a 16-byte salt has two padding characters");
        String unpadded = "$" + String.join("$", f[0], f[1], f[2].replace("=", ""), f[3], f[4]);
        assertEquals(ObfuscatorException.Kind.INVALID_STRING, unobfuscateError(o, unpadded));
    }

    @ParameterizedTest
    @MethodSource("kdfFieldCases")
    void kdfFieldParsing(String kdfField, ObfuscatorException.Kind want) {
        String input = "$o2$" + kdfField + "$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA==";
        assertEquals(want, unobfuscateError(fastObfuscator(), input));
    }

    private static Stream<Arguments> kdfFieldCases() {
        ObfuscatorException.Kind invalid = ObfuscatorException.Kind.INVALID_STRING;
        ObfuscatorException.Kind range = ObfuscatorException.Kind.KDF_PARAMS_OUT_OF_RANGE;
        ObfuscatorException.Kind unsupported = ObfuscatorException.Kind.UNSUPPORTED_KDF;
        return Stream.of(
                Arguments.of("", unsupported),
                Arguments.of("argon2", unsupported),
                Arguments.of("argon2id", invalid),
                Arguments.of("argon2id,m=19456,t=1", invalid),
                Arguments.of("argon2id,m=19456,t=1,p=1,", invalid),
                Arguments.of("argon2id,m=+19456,t=1,p=1", invalid),
                Arguments.of("argon2id,m=-1,t=1,p=1", invalid),
                Arguments.of("argon2id,m=,t=1,p=1", invalid),
                Arguments.of("argon2id,m=19456,t=1,p=256", invalid),        // p does not fit 8 bits
                Arguments.of("argon2id,m=4294967296,t=1,p=1", invalid),     // m does not fit 32 bits
                Arguments.of("argon2id,m=99999999999999999999999,t=1,p=1", invalid),
                Arguments.of("argon2id,m=4294967295,t=1,p=1", range),
                Arguments.of("argon2id,m=19456,t=0,p=1", range),
                Arguments.of("argon2id,m=19456,t=17,p=1", range),
                Arguments.of("argon2id,m=19456,t=1,p=0", range),
                Arguments.of("argon2id,m=19456,t=1,p=17", range),
                Arguments.of("argon2id,m=0001,t=1,p=1", range),             // bounds are checked before the canonical form
                Arguments.of("pbkdf2-sha256,i=0600000", invalid),
                Arguments.of("pbkdf2-sha256,i=2147483648", invalid),        // i does not fit 31 bits
                Arguments.of("pbkdf2-sha256,i=10000001", range),
                Arguments.of("pbkdf2-sha256", invalid),
                Arguments.of("hkdf-sha256,x=1", invalid)
        );
    }

    @Test
    void readsLegacyO1FromJfuscator1() throws Exception {
        // jfuscator 1.x wrote o1 with the JDK's PBKDF2 (char[] as UTF-8) and an 8-byte salt.
        String passphrase = "pässphrase";
        byte[] salt = "8bytes!!".getBytes(StandardCharsets.US_ASCII);
        byte[] nonce = "twelve bytes".getBytes(StandardCharsets.US_ASCII);
        byte[] legacyKey = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(new PBEKeySpec(passphrase.toCharArray(), salt, 1000, 256)).getEncoded();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(legacyKey, "AES"), new GCMParameterSpec(128, nonce));
        byte[] ciphertext = cipher.doFinal("legacy secret".getBytes(StandardCharsets.UTF_8));
        Base64.Encoder b64 = Base64.getEncoder();
        String o1 = "$o1$" + b64.encodeToString(salt) + "$" + b64.encodeToString(nonce) + "$" + b64.encodeToString(ciphertext);

        Obfuscator o = new Obfuscator(passphrase.getBytes(StandardCharsets.UTF_8));
        assertEquals("legacy secret", o.unobfuscate(o1));
        assertTrue(o.needsUpgrade(o1));
    }

    // ---- needsUpgrade ----

    @Test
    void needsUpgrade() throws ObfuscatorException {
        Obfuscator current = fastObfuscator();
        String fresh = current.obfuscate("x");
        assertFalse(current.needsUpgrade(fresh));

        Obfuscator strongerKdf = new Obfuscator(PASSPHRASE, fast().withArgon2id(32768, 2, 2).build());
        assertTrue(strongerKdf.needsUpgrade(fresh));

        Obfuscator pbkdf2 = new Obfuscator(PASSPHRASE, ObfuscatorConfig.builder().withPBKDF2(600_000).build());
        assertTrue(pbkdf2.needsUpgrade(fresh));

        Obfuscator longerSalt = new Obfuscator(PASSPHRASE, fast().withSaltLength(32).build());
        assertTrue(longerSalt.needsUpgrade(fresh));
        assertFalse(current.needsUpgrade(longerSalt.obfuscate("x")), "a longer salt than configured is fine");
    }

    @Test
    void needsUpgradeDoesNotCheckSecretKind() throws ObfuscatorException {
        String fresh = fastObfuscator().obfuscate("x");
        assertTrue(Obfuscator.newWithKey(key(1)).needsUpgrade(fresh));
    }

    @Test
    void needsUpgradeErrors() {
        Obfuscator o = fastObfuscator();
        assertEquals(ObfuscatorException.Kind.INVALID_STRING,
                assertThrows(ObfuscatorException.class, () -> o.needsUpgrade("o2$x")).getKind());
        assertEquals(ObfuscatorException.Kind.INVALID_STRING,
                assertThrows(ObfuscatorException.class, () -> o.needsUpgrade("$o1$a$b")).getKind());
        assertEquals(ObfuscatorException.Kind.INVALID_STRING,
                assertThrows(ObfuscatorException.class,
                        () -> o.needsUpgrade("$o2$" + FAST_KDF + "$not-base64!$n$c")).getKind());
        assertEquals(ObfuscatorException.Kind.UNSUPPORTED_KDF,
                assertThrows(ObfuscatorException.class, () -> o.needsUpgrade("$o2$scrypt$s$n$c")).getKind());
        assertEquals(ObfuscatorException.Kind.UNSUPPORTED_VERSION,
                assertThrows(ObfuscatorException.class, () -> o.needsUpgrade("$o3$a$b$c$d")).getKind());
    }

    // ---- construction ----

    @Test
    void passphraseIsCopied() throws ObfuscatorException {
        byte[] passphrase = "mutable".getBytes(StandardCharsets.UTF_8);
        Obfuscator o = new Obfuscator(passphrase, fast().build());
        String obfuscated = o.obfuscate("x");
        Arrays.fill(passphrase, (byte) 0);
        assertEquals("x", o.unobfuscate(obfuscated));
    }

    @Test
    void keyIsCopied() throws ObfuscatorException {
        byte[] key = key(9);
        Obfuscator o = Obfuscator.newWithKey(key);
        String obfuscated = o.obfuscate("x");
        Arrays.fill(key, (byte) 0);
        assertEquals("x", o.unobfuscate(obfuscated));
    }

    @Test
    void invalidPassphrase() {
        assertThrows(IllegalArgumentException.class, () -> new Obfuscator(null));
        assertThrows(IllegalArgumentException.class, () -> new Obfuscator(new byte[0]));
        assertThrows(IllegalArgumentException.class, () -> new Obfuscator(PASSPHRASE, null));
    }

    @Test
    void invalidKey() {
        assertThrows(IllegalArgumentException.class, () -> Obfuscator.newWithKey(null));
        assertThrows(IllegalArgumentException.class, () -> Obfuscator.newWithKey(new byte[31]));
        assertThrows(IllegalArgumentException.class, () -> Obfuscator.newWithKey(new byte[33]));
        assertThrows(IllegalArgumentException.class,
                () -> Obfuscator.newWithKey(key(1), ObfuscatorConfig.builder().withPBKDF2(600_000).build()));
        assertThrows(IllegalArgumentException.class,
                () -> Obfuscator.newWithKey(key(1), fast().build()));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 8, 15, 256})
    void invalidSaltLength(int saltLength) {
        assertThrows(IllegalArgumentException.class,
                () -> ObfuscatorConfig.builder().withSaltLength(saltLength).build());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "a", "Z", "0", "+", "/", "=", ",", "-", "$a$"})
    void invalidSeparator(String separator) {
        assertThrows(IllegalArgumentException.class,
                () -> ObfuscatorConfig.builder().withSeparator(separator).build());
    }

    @Test
    void nullSeparator() {
        assertThrows(IllegalArgumentException.class, () -> ObfuscatorConfig.builder().withSeparator(null).build());
    }

    @Test
    void kdfBoundsAtConstruction() {
        assertThrows(IllegalArgumentException.class, () -> ObfuscatorConfig.builder().withArgon2id(19455, 1, 1).build());
        assertThrows(IllegalArgumentException.class, () -> ObfuscatorConfig.builder().withArgon2id(1048577, 1, 1).build());
        assertThrows(IllegalArgumentException.class, () -> ObfuscatorConfig.builder().withArgon2id(19456, 0, 1).build());
        assertThrows(IllegalArgumentException.class, () -> ObfuscatorConfig.builder().withArgon2id(19456, 17, 1).build());
        assertThrows(IllegalArgumentException.class, () -> ObfuscatorConfig.builder().withArgon2id(19456, 1, 0).build());
        assertThrows(IllegalArgumentException.class, () -> ObfuscatorConfig.builder().withArgon2id(19456, 1, 17).build());
        assertThrows(IllegalArgumentException.class, () -> ObfuscatorConfig.builder().withPBKDF2(599_999).build());
        assertThrows(IllegalArgumentException.class, () -> ObfuscatorConfig.builder().withPBKDF2(10_000_001).build());
    }

    @Test
    void configReportsKdfField() {
        assertEquals("argon2id,m=65536,t=3,p=4", ObfuscatorConfig.defaults().getKdf());
        assertEquals(FAST_KDF, fast().build().getKdf());
    }

    // ---- concurrency ----

    @Test
    void safeForConcurrentUse() throws Exception {
        Obfuscator o = Obfuscator.newWithKey(key(3));
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            List<Callable<Void>> tasks = new ArrayList<>();
            for (int i = 0; i < 64; i++) {
                String text = "secret-" + i;
                tasks.add(() -> {
                    assertEquals(text, o.unobfuscate(o.obfuscate(text)));
                    return null;
                });
            }
            for (Future<Void> result : pool.invokeAll(tasks)) {
                result.get();
            }
        } finally {
            pool.shutdownNow();
        }
    }
}

package rs.in.devlabs.obfuscator;

import com.google.gson.Gson;
import com.google.gson.annotations.SerializedName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Runs the shared cross-language test vectors. {@code vectors.json} is a copy, unchanged,
 * of {@code testdata/vectors.json} from the Go reference {@code github.com/IQooLogic/obfuscator/v2},
 * commit 5c9af1d1fd129049491a0005aa34b4c8f2640606. Never edit it: a changed vector
 * means a broken format.
 */
class VectorsTest {

    private static final String VECTORS_RESOURCE = "/vectors.json";

    static final class ValidVector {
        String name;
        String version;
        @SerializedName("secret_kind")
        String secretKind;
        String passphrase;
        @SerializedName("key_hex")
        String keyHex;
        String separator;
        String kdf;
        @SerializedName("salt_hex")
        String saltHex;
        @SerializedName("nonce_hex")
        String nonceHex;
        String plaintext;
        String obfuscated;
        @SerializedName("decrypt_only")
        boolean decryptOnly;
    }

    static final class InvalidVector {
        String name;
        @SerializedName("secret_kind")
        String secretKind;
        String passphrase;
        @SerializedName("key_hex")
        String keyHex;
        String separator;
        String input;
        String error;
    }

    static final class VectorFile {
        List<ValidVector> valid;
        List<InvalidVector> invalid;
    }

    private static VectorFile loadVectors() throws IOException {
        InputStream stream = VectorsTest.class.getResourceAsStream(VECTORS_RESOURCE);
        assertNotNull(stream, VECTORS_RESOURCE + " is missing from the test resources");
        try (Reader reader = new InputStreamReader(stream, StandardCharsets.UTF_8)) {
            VectorFile vectors = new Gson().fromJson(reader, VectorFile.class);
            if (vectors.valid == null || vectors.valid.isEmpty() || vectors.invalid == null || vectors.invalid.isEmpty()) {
                fail(VECTORS_RESOURCE + " has no vectors");
            }
            return vectors;
        }
    }

    /**
     * Builds the Obfuscator a vector describes. kdf may be null for decrypt-only
     * vectors; saltLength is 0 when the vector has no salt.
     */
    private static Obfuscator vectorObfuscator(String secretKind, String passphrase, String keyHex,
                                               String separator, String kdf, int saltLength) throws ObfuscatorException {
        ObfuscatorConfig.Builder builder = ObfuscatorConfig.builder().withSeparator(separator);
        if (saltLength > 0) {
            builder.withSaltLength(saltLength);
        }

        if ("key".equals(secretKind)) {
            return Obfuscator.newWithKey(decodeHex(keyHex), builder.build());
        }

        if (kdf != null && !kdf.isEmpty()) {
            KdfParams params = KdfParams.parse(kdf);
            switch (params.id()) {
                case KdfParams.ARGON2ID:
                    builder.withArgon2id(params.argon2MemoryKiB(), params.argon2Passes(), params.argon2Threads());
                    break;
                case KdfParams.PBKDF2_SHA256:
                    builder.withPBKDF2(params.pbkdf2Iterations());
                    break;
                default:
                    fail("kdf " + kdf + " needs secret kind key");
            }
        }
        return new Obfuscator(passphrase.getBytes(StandardCharsets.UTF_8), builder.build());
    }

    @TestFactory
    List<DynamicTest> validVectors() throws IOException {
        List<DynamicTest> tests = new ArrayList<>();
        for (ValidVector v : loadVectors().valid) {
            tests.add(DynamicTest.dynamicTest(v.name, () -> {
                byte[] salt = null;
                byte[] nonce = null;
                if (!v.decryptOnly) {
                    salt = decodeHex(v.saltHex);
                    nonce = decodeHex(v.nonceHex);
                }
                Obfuscator o = vectorObfuscator(v.secretKind, v.passphrase, v.keyHex, v.separator, v.kdf,
                        salt == null ? 0 : salt.length);

                if (!v.decryptOnly) {
                    assertEquals(v.obfuscated, o.seal(v.plaintext, salt, nonce), "encrypt mismatch");
                }
                assertEquals(v.plaintext, o.unobfuscate(v.obfuscated), "decrypt mismatch");
            }));
        }
        return tests;
    }

    @TestFactory
    List<DynamicTest> invalidVectors() throws IOException {
        List<DynamicTest> tests = new ArrayList<>();
        for (InvalidVector v : loadVectors().invalid) {
            tests.add(DynamicTest.dynamicTest(v.name, () -> {
                ObfuscatorException.Kind want = ObfuscatorException.Kind.valueOf(v.error.toUpperCase(Locale.ROOT));
                Obfuscator o = vectorObfuscator(v.secretKind, v.passphrase, v.keyHex, v.separator, null, 0);

                ObfuscatorException e = assertThrows(ObfuscatorException.class, () -> o.unobfuscate(v.input));
                assertEquals(want, e.getKind(), "error category, message: " + e.getMessage());
            }));
        }
        return tests;
    }

    static byte[] decodeHex(String hex) {
        if (hex == null || hex.length() % 2 != 0) {
            throw new IllegalArgumentException("invalid hex: " + hex);
        }
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int high = Character.digit(hex.charAt(2 * i), 16);
            int low = Character.digit(hex.charAt(2 * i + 1), 16);
            if (high < 0 || low < 0) {
                throw new IllegalArgumentException("invalid hex: " + hex);
            }
            out[i] = (byte) ((high << 4) | low);
        }
        return out;
    }
}

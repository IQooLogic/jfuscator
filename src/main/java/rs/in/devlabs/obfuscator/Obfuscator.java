package rs.in.devlabs.obfuscator;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.KeyParameter;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

/**
 * Obfuscator encrypts short secrets, such as passwords and API keys, into
 * self-describing strings that are safe to store in configuration files.
 *
 * <p>New strings use format o2: AES-256-GCM with a key from Argon2id (default),
 * PBKDF2-SHA256 (FIPS deployments) or HKDF-SHA256 (raw 32-byte keys). The string
 * names its KDF and parameters, so the defaults can change without breaking stored
 * strings. Strings in the legacy format o1 still decrypt.
 *
 * <p>The format is defined by the cross-language specification of the Go reference
 * implementation {@code github.com/IQooLogic/obfuscator/v2}. Instances are immutable
 * and safe for concurrent use.
 */
public final class Obfuscator {

    /** The default salt length in bytes. */
    public static final int DEFAULT_SALT_LENGTH = 16;
    /** The smallest salt length allowed for new strings. */
    public static final int MIN_SALT_LENGTH = 16;
    /** The largest salt length allowed. */
    public static final int MAX_SALT_LENGTH = 255;
    /** The AES-256 key size in bytes, and the key size {@link #newWithKey(byte[])} requires. */
    public static final int KEY_SIZE = 32;
    /** The default separator between the fields of an obfuscated string. */
    public static final String DEFAULT_SEPARATOR = "$";
    /** The legacy format: PBKDF2-SHA256 with 1,000 iterations. Read only. */
    public static final String VERSION_V1 = "o1";
    /** The self-describing format with a KDF field. */
    public static final String VERSION_V2 = "o2";
    /** The format that {@link #obfuscate(String)} writes. */
    public static final String VERSION = VERSION_V2;

    /** Default Argon2id memory in KiB (RFC 9106, second recommended option). */
    public static final int DEFAULT_ARGON2ID_MEMORY_KIB = 64 * 1024;
    /** Default Argon2id passes. */
    public static final int DEFAULT_ARGON2ID_PASSES = 3;
    /** Default Argon2id lanes. */
    public static final int DEFAULT_ARGON2ID_THREADS = 4;
    /** Default PBKDF2-HMAC-SHA256 iterations (OWASP recommendation). */
    public static final int DEFAULT_PBKDF2_ITERATIONS = 600_000;

    /** Smallest Argon2id memory in KiB. Bounds apply to new strings and to strings read. */
    public static final int MIN_ARGON2ID_MEMORY_KIB = 19 * 1024;
    /** Largest Argon2id memory in KiB. Stops crafted input from forcing huge memory use. */
    public static final int MAX_ARGON2ID_MEMORY_KIB = 1024 * 1024;
    /** Smallest Argon2id passes. */
    public static final int MIN_ARGON2ID_PASSES = 1;
    /** Largest Argon2id passes. */
    public static final int MAX_ARGON2ID_PASSES = 16;
    /** Smallest Argon2id lanes. */
    public static final int MIN_ARGON2ID_THREADS = 1;
    /** Largest Argon2id lanes. */
    public static final int MAX_ARGON2ID_THREADS = 16;
    /** Smallest PBKDF2 iterations. */
    public static final int MIN_PBKDF2_ITERATIONS = 600_000;
    /** Largest PBKDF2 iterations. */
    public static final int MAX_PBKDF2_ITERATIONS = 10_000_000;

    private static final int NONCE_SIZE = 12;
    private static final int GCM_TAG_SIZE = 16;
    private static final int LEGACY_PBKDF2_ITERATIONS = 1000;
    private static final int FIELD_COUNT_V1 = 4; // version, salt, nonce, ciphertext
    private static final int FIELD_COUNT_V2 = 5; // version, kdf, salt, nonce, ciphertext
    /** Fixed HKDF label of the format. It is not an import path and must never change. */
    private static final byte[] HKDF_INFO =
            "github.com/IQooLogic/obfuscator o2 hkdf-sha256".getBytes(StandardCharsets.US_ASCII);

    private static final SecureRandom RANDOM = new SecureRandom();

    /** Exactly one of passphrase and key is set. */
    private final byte[] passphrase;
    private final byte[] key;
    private final int saltLength;
    private final String separator;
    private final KdfParams kdf;

    private Obfuscator(byte[] passphrase, byte[] key, ObfuscatorConfig config, KdfParams kdf) {
        this.passphrase = passphrase;
        this.key = key;
        this.saltLength = config.getSaltLength();
        this.separator = config.getSeparator();
        this.kdf = kdf;
    }

    /**
     * Creates an Obfuscator that derives keys from the passphrase with Argon2id and
     * default settings. The passphrase bytes are used as given (encode text as UTF-8)
     * and are copied.
     *
     * @param passphrase The passphrase
     * @throws IllegalArgumentException if the passphrase is null or empty
     */
    public Obfuscator(byte[] passphrase) {
        this(passphrase, ObfuscatorConfig.defaults());
    }

    /**
     * Creates an Obfuscator that derives keys from the passphrase with the KDF of the
     * configuration. The passphrase is copied.
     *
     * @param passphrase The passphrase
     * @param config The configuration
     * @throws IllegalArgumentException if the passphrase is null or empty, or the configuration is null
     */
    public Obfuscator(byte[] passphrase, ObfuscatorConfig config) {
        this(copyPassphrase(passphrase), null, requireConfig(config), config.kdfParams());
    }

    /**
     * Creates an Obfuscator for a random key of exactly {@link #KEY_SIZE} bytes, for
     * example from a KMS or a secret store, with default settings. Each string gets
     * its own key from HKDF-SHA256(key, salt). The key is copied.
     *
     * @param key The 32-byte key
     * @return The Obfuscator
     * @throws IllegalArgumentException if the key is null or not 32 bytes
     */
    public static Obfuscator newWithKey(byte[] key) {
        return newWithKey(key, ObfuscatorConfig.defaults());
    }

    /**
     * Creates an Obfuscator for a random key of exactly {@link #KEY_SIZE} bytes. The
     * configuration must not select a KDF: key mode always uses HKDF-SHA256.
     * The key is copied.
     *
     * @param key The 32-byte key
     * @param config The configuration (salt length and separator)
     * @return The Obfuscator
     * @throws IllegalArgumentException if the key is null or not 32 bytes, the
     *                                  configuration is null, or it selects a KDF
     */
    public static Obfuscator newWithKey(byte[] key, ObfuscatorConfig config) {
        if (key == null || key.length != KEY_SIZE) {
            throw new IllegalArgumentException("invalid configuration: key must be " + KEY_SIZE + " bytes, got "
                    + (key == null ? "null" : String.valueOf(key.length)));
        }
        requireConfig(config);
        if (config.isKdfOptionSet()) {
            throw new IllegalArgumentException("invalid configuration: kdf options need a passphrase; newWithKey always uses "
                    + KdfParams.HKDF_SHA256);
        }
        return new Obfuscator(null, key.clone(), config, KdfParams.hkdf());
    }

    private static byte[] copyPassphrase(byte[] passphrase) {
        if (passphrase == null) {
            throw new IllegalArgumentException("invalid configuration: passphrase must not be null");
        }
        if (passphrase.length == 0) {
            throw new IllegalArgumentException("invalid configuration: passphrase must not be empty");
        }
        return passphrase.clone();
    }

    private static ObfuscatorConfig requireConfig(ObfuscatorConfig config) {
        if (config == null) {
            throw new IllegalArgumentException("invalid configuration: config must not be null");
        }
        return config;
    }

    /**
     * Encrypts text into a string in format o2. The output differs on every call
     * because the salt and nonce are random.
     *
     * @param text The text to obfuscate; it is encoded as UTF-8
     * @return The obfuscated string
     * @throws ObfuscatorException if the crypto runtime fails
     */
    public String obfuscate(String text) throws ObfuscatorException {
        if (text == null) {
            throw new IllegalArgumentException("text must not be null");
        }
        byte[] salt = new byte[saltLength];
        byte[] nonce = new byte[NONCE_SIZE];
        RANDOM.nextBytes(salt);
        RANDOM.nextBytes(nonce);
        return seal(text, salt, nonce);
    }

    /**
     * Builds an o2 string from a caller-supplied salt and nonce. {@link #obfuscate(String)}
     * passes random values; the cross-language test vectors pass fixed ones.
     * Never use a fixed nonce outside tests.
     */
    String seal(String text, byte[] salt, byte[] nonce) throws ObfuscatorException {
        String kdfField = kdf.encode();
        byte[] derivedKey = deriveKey(kdf, salt);
        byte[] ciphertext;
        try {
            Cipher cipher = newCipher(Cipher.ENCRYPT_MODE, derivedKey, nonce);
            cipher.updateAAD(additionalDataV2(kdfField, salt));
            ciphertext = cipher.doFinal(text.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new ObfuscatorException(ObfuscatorException.Kind.CRYPTO_FAILURE, "obfuscate: encrypt", e);
        } finally {
            Arrays.fill(derivedKey, (byte) 0);
        }

        Base64.Encoder encoder = Base64.getEncoder();
        return separator + String.join(separator,
                VERSION_V2,
                kdfField,
                encoder.encodeToString(salt),
                encoder.encodeToString(nonce),
                encoder.encodeToString(ciphertext));
    }

    /**
     * Decrypts a string in format o1 or o2.
     *
     * @param obfuscatedText The obfuscated string
     * @return The original text
     * @throws ObfuscatorException if the string is malformed, needs the other secret
     *                             kind, or decryption fails; {@link ObfuscatorException#getKind()}
     *                             gives the category
     */
    public String unobfuscate(String obfuscatedText) throws ObfuscatorException {
        String[] fields = splitFields(obfuscatedText);
        byte[] plaintext;
        if (VERSION_V1.equals(fields[0])) {
            plaintext = decryptV1(fields);
        } else if (VERSION_V2.equals(fields[0])) {
            plaintext = decryptV2(fields);
        } else {
            throw new ObfuscatorException(ObfuscatorException.Kind.UNSUPPORTED_VERSION,
                    "unobfuscate: unsupported obfuscator version");
        }
        return new String(plaintext, StandardCharsets.UTF_8);
    }

    /**
     * Reports whether the string was made with an older format, another KDF or KDF
     * cost, or a shorter salt than this Obfuscator uses now. Callers re-obfuscate such
     * strings to migrate them. It parses the header only: it does not derive a key,
     * does not decrypt, and does not check the secret kind.
     *
     * @param obfuscatedText The obfuscated string
     * @return true if the string should be re-obfuscated
     * @throws ObfuscatorException if the header is malformed or the version is unknown
     */
    public boolean needsUpgrade(String obfuscatedText) throws ObfuscatorException {
        String[] fields = splitFields(obfuscatedText);
        if (VERSION_V1.equals(fields[0])) {
            requireFieldCount(VERSION_V1, fields, FIELD_COUNT_V1);
            return true;
        }
        if (VERSION_V2.equals(fields[0])) {
            requireFieldCount(VERSION_V2, fields, FIELD_COUNT_V2);
            KdfParams params = KdfParams.parse(fields[1]);
            byte[] salt = decodeField("salt", fields[2]);
            return !params.equals(kdf) || salt.length < saltLength;
        }
        throw new ObfuscatorException(ObfuscatorException.Kind.UNSUPPORTED_VERSION,
                "needs upgrade: unsupported obfuscator version");
    }

    /**
     * Checks the leading separator and returns the fields after it. The field count
     * is checked per version by the caller.
     */
    private String[] splitFields(String obfuscatedText) throws ObfuscatorException {
        if (obfuscatedText == null || !obfuscatedText.startsWith(separator)) {
            throw new ObfuscatorException(ObfuscatorException.Kind.INVALID_STRING,
                    "input does not start with the separator");
        }
        return splitLiteral(obfuscatedText.substring(separator.length()), separator);
    }

    /**
     * Splits on a literal separator and keeps empty fields, like Go's strings.Split.
     * String.split is not used: it takes a regex and drops trailing empty fields.
     */
    static String[] splitLiteral(String text, String separator) {
        List<String> parts = new ArrayList<>();
        int start = 0;
        int index;
        while ((index = text.indexOf(separator, start)) >= 0) {
            parts.add(text.substring(start, index));
            start = index + separator.length();
        }
        parts.add(text.substring(start));
        return parts.toArray(new String[0]);
    }

    private static void requireFieldCount(String version, String[] fields, int want) throws ObfuscatorException {
        if (fields.length != want) {
            throw new ObfuscatorException(ObfuscatorException.Kind.INVALID_STRING,
                    version + ": want " + want + " fields, got " + fields.length);
        }
    }

    /**
     * Decrypts the legacy format: PBKDF2-SHA256 with 1,000 iterations, no additional data.
     */
    private byte[] decryptV1(String[] fields) throws ObfuscatorException {
        requireFieldCount(VERSION_V1, fields, FIELD_COUNT_V1);
        if (passphrase == null) {
            throw new ObfuscatorException(ObfuscatorException.Kind.SECRET_MISMATCH,
                    "o1: string needs a passphrase, this obfuscator holds a raw key");
        }

        byte[] salt = decodeField("salt", fields[1]);
        byte[] nonce = decodeNonce(fields[2]);
        byte[] ciphertext = decodeCiphertext(fields[3]);
        if (salt.length == 0 || salt.length > MAX_SALT_LENGTH) {
            throw new ObfuscatorException(ObfuscatorException.Kind.INVALID_STRING,
                    "o1: salt length " + salt.length + " not in [1, " + MAX_SALT_LENGTH + "]");
        }

        byte[] derivedKey = pbkdf2Sha256(passphrase, salt, LEGACY_PBKDF2_ITERATIONS);
        return open(derivedKey, nonce, ciphertext, null);
    }

    private byte[] decryptV2(String[] fields) throws ObfuscatorException {
        requireFieldCount(VERSION_V2, fields, FIELD_COUNT_V2);

        String kdfField = fields[1];
        KdfParams params = KdfParams.parse(kdfField);

        byte[] salt = decodeField("salt", fields[2]);
        byte[] nonce = decodeNonce(fields[3]);
        byte[] ciphertext = decodeCiphertext(fields[4]);
        if (salt.length < MIN_SALT_LENGTH || salt.length > MAX_SALT_LENGTH) {
            throw new ObfuscatorException(ObfuscatorException.Kind.INVALID_STRING,
                    "o2: salt length " + salt.length + " not in [" + MIN_SALT_LENGTH + ", " + MAX_SALT_LENGTH + "]");
        }

        byte[] derivedKey = deriveKey(params, salt);
        return open(derivedKey, nonce, ciphertext, additionalDataV2(kdfField, salt));
    }

    /**
     * Derives the AES key for one string. Fails with SECRET_MISMATCH when the KDF
     * needs a passphrase and this Obfuscator holds a raw key, or the reverse.
     */
    private byte[] deriveKey(KdfParams params, byte[] salt) throws ObfuscatorException {
        boolean hasPassphrase = passphrase != null;
        if (params.needsPassphrase() != hasPassphrase) {
            throw new ObfuscatorException(ObfuscatorException.Kind.SECRET_MISMATCH,
                    "kdf " + params.id() + ": string needs a different secret kind (passphrase or raw key)");
        }

        switch (params.id()) {
            case KdfParams.ARGON2ID:
                return argon2id(passphrase, salt, params);
            case KdfParams.PBKDF2_SHA256:
                return pbkdf2Sha256(passphrase, salt, params.pbkdf2Iterations());
            case KdfParams.HKDF_SHA256:
                return hkdfSha256(key, salt);
            default:
                throw new ObfuscatorException(ObfuscatorException.Kind.UNSUPPORTED_KDF, "unsupported kdf");
        }
    }

    private static byte[] argon2id(byte[] password, byte[] salt, KdfParams params) {
        Argon2Parameters argon2Parameters = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withMemoryAsKB(params.argon2MemoryKiB())
                .withIterations(params.argon2Passes())
                .withParallelism(params.argon2Threads())
                .withSalt(salt)
                .build();
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(argon2Parameters);
        byte[] out = new byte[KEY_SIZE];
        generator.generateBytes(password, out);
        return out;
    }

    /**
     * PBKDF2-HMAC-SHA256 over the raw passphrase bytes. The JDK's PBEKeySpec takes
     * char[] and would change non-UTF-8 passphrases, so Bouncy Castle is used.
     */
    private static byte[] pbkdf2Sha256(byte[] password, byte[] salt, int iterations) {
        PKCS5S2ParametersGenerator generator = new PKCS5S2ParametersGenerator(new SHA256Digest());
        generator.init(password, salt, iterations);
        return ((KeyParameter) generator.generateDerivedParameters(KEY_SIZE * 8)).getKey();
    }

    private static byte[] hkdfSha256(byte[] inputKey, byte[] salt) {
        HKDFBytesGenerator generator = new HKDFBytesGenerator(new SHA256Digest());
        generator.init(new HKDFParameters(inputKey, salt, HKDF_INFO));
        byte[] out = new byte[KEY_SIZE];
        generator.generateBytes(out, 0, out.length);
        return out;
    }

    /**
     * Binds the version, KDF field and salt to the ciphertext:
     * {@code "o2" || 0x00 || kdf-field || 0x00 || salt}. It does not depend on the separator.
     */
    private static byte[] additionalDataV2(String kdfField, byte[] salt) {
        byte[] version = VERSION_V2.getBytes(StandardCharsets.US_ASCII);
        byte[] kdfBytes = kdfField.getBytes(StandardCharsets.UTF_8);
        byte[] aad = new byte[version.length + 1 + kdfBytes.length + 1 + salt.length];
        int offset = 0;
        System.arraycopy(version, 0, aad, offset, version.length);
        offset += version.length + 1;
        System.arraycopy(kdfBytes, 0, aad, offset, kdfBytes.length);
        offset += kdfBytes.length + 1;
        System.arraycopy(salt, 0, aad, offset, salt.length);
        return aad;
    }

    private static Cipher newCipher(int mode, byte[] derivedKey, byte[] nonce) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, new SecretKeySpec(derivedKey, "AES"), new GCMParameterSpec(GCM_TAG_SIZE * 8, nonce));
        return cipher;
    }

    /**
     * Decrypts and authenticates, then zeroes the derived key.
     */
    private static byte[] open(byte[] derivedKey, byte[] nonce, byte[] ciphertext, byte[] additionalData)
            throws ObfuscatorException {
        try {
            Cipher cipher = newCipher(Cipher.DECRYPT_MODE, derivedKey, nonce);
            if (additionalData != null) {
                cipher.updateAAD(additionalData);
            }
            return cipher.doFinal(ciphertext);
        } catch (AEADBadTagException e) {
            throw new ObfuscatorException(ObfuscatorException.Kind.DECRYPT_FAILED,
                    "decryption failed: wrong secret or tampered string", e);
        } catch (GeneralSecurityException e) {
            throw new ObfuscatorException(ObfuscatorException.Kind.CRYPTO_FAILURE, "unobfuscate: decrypt", e);
        } finally {
            Arrays.fill(derivedKey, (byte) 0);
        }
    }

    private static byte[] decodeNonce(String field) throws ObfuscatorException {
        byte[] nonce = decodeField("nonce", field);
        if (nonce.length != NONCE_SIZE) {
            throw new ObfuscatorException(ObfuscatorException.Kind.INVALID_STRING,
                    "nonce length " + nonce.length + ", want " + NONCE_SIZE);
        }
        return nonce;
    }

    private static byte[] decodeCiphertext(String field) throws ObfuscatorException {
        byte[] ciphertext = decodeField("ciphertext", field);
        if (ciphertext.length < GCM_TAG_SIZE) {
            throw new ObfuscatorException(ObfuscatorException.Kind.INVALID_STRING,
                    "ciphertext length " + ciphertext.length + " is shorter than the gcm tag");
        }
        return ciphertext;
    }

    /**
     * Decodes standard padded base64. Only the canonical encoding is accepted: Java's
     * decoder also accepts unpadded input, which the Go reference rejects.
     */
    private static byte[] decodeField(String name, String field) throws ObfuscatorException {
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(field);
        } catch (IllegalArgumentException e) {
            throw new ObfuscatorException(ObfuscatorException.Kind.INVALID_STRING, "decode " + name + ": not base64", e);
        }
        if (!Base64.getEncoder().encodeToString(decoded).equals(field)) {
            throw new ObfuscatorException(ObfuscatorException.Kind.INVALID_STRING,
                    "decode " + name + ": not canonical padded base64");
        }
        return decoded;
    }
}

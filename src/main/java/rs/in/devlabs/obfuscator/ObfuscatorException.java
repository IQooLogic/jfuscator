package rs.in.devlabs.obfuscator;

/**
 * Exception thrown when an obfuscated string cannot be written or read.
 * {@link #getKind()} gives the error category that the cross-language format
 * specification uses, so callers can tell a wrong secret from a malformed string.
 */
public class ObfuscatorException extends Exception {

    private static final long serialVersionUID = 2L;

    /**
     * Error categories. The names match the categories in the format specification
     * and the shared test vectors ({@code invalid_string}, {@code decrypt_failed}, ...).
     */
    public enum Kind {
        /** Malformed input: separator, field count, base64, lengths, non-canonical KDF field. */
        INVALID_STRING,
        /** The version field is not {@code o1} or {@code o2}. */
        UNSUPPORTED_VERSION,
        /** The KDF id in the string is not known. */
        UNSUPPORTED_KDF,
        /** The KDF parameters in the string are outside the allowed bounds. */
        KDF_PARAMS_OUT_OF_RANGE,
        /** The string needs the other secret kind (passphrase or raw key). */
        SECRET_MISMATCH,
        /** Wrong secret, or the string was changed (GCM authentication failed). */
        DECRYPT_FAILED,
        /** The Java crypto runtime failed; not caused by the input. */
        CRYPTO_FAILURE
    }

    /** The error category. */
    private final Kind kind;

    /**
     * Creates a new ObfuscatorException.
     *
     * @param kind The error category
     * @param message The exception message; it must not contain secrets or plaintext
     */
    public ObfuscatorException(Kind kind, String message) {
        super(message);
        this.kind = kind;
    }

    /**
     * Creates a new ObfuscatorException with a cause.
     *
     * @param kind The error category
     * @param message The exception message; it must not contain secrets or plaintext
     * @param cause The cause of this exception
     */
    public ObfuscatorException(Kind kind, String message, Throwable cause) {
        super(message, cause);
        this.kind = kind;
    }

    /**
     * Gets the error category.
     *
     * @return The error category
     */
    public Kind getKind() {
        return kind;
    }
}

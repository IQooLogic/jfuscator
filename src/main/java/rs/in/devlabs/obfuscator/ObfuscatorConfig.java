package rs.in.devlabs.obfuscator;

/**
 * Immutable configuration for an {@link Obfuscator}: salt length, separator and
 * key derivation function. Build it with {@link #builder()}.
 * The configuration does not hold the secret; pass the secret to the
 * {@link Obfuscator} constructor or to {@link Obfuscator#newWithKey(byte[], ObfuscatorConfig)}.
 */
public final class ObfuscatorConfig {

    /**
     * The characters that can occur in encoded fields. A separator must not contain any of them.
     */
    public static final String SEPARATOR_FORBIDDEN_CHARS =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=,-";

    private final int saltLength;
    private final String separator;
    private final KdfParams kdf;
    private final boolean kdfOptionSet;

    private ObfuscatorConfig(Builder builder) {
        this.saltLength = builder.saltLength;
        this.separator = builder.separator;
        this.kdf = builder.kdf;
        this.kdfOptionSet = builder.kdfOptionSet;
    }

    /**
     * Returns the default configuration: 16-byte salt, separator {@code $},
     * Argon2id with 64 MiB, 3 passes and 4 threads.
     *
     * @return The default configuration
     */
    public static ObfuscatorConfig defaults() {
        return builder().build();
    }

    /**
     * Creates a builder that starts from the default configuration.
     *
     * @return The builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Gets the salt length in bytes.
     *
     * @return The salt length
     */
    public int getSaltLength() {
        return saltLength;
    }

    /**
     * Gets the separator.
     *
     * @return The separator
     */
    public String getSeparator() {
        return separator;
    }

    /**
     * Gets the KDF field that new strings get, for example {@code argon2id,m=65536,t=3,p=4}.
     * In key mode the KDF is always {@code hkdf-sha256}, whatever this returns.
     *
     * @return The canonical KDF field
     */
    public String getKdf() {
        return kdf.encode();
    }

    KdfParams kdfParams() {
        return kdf;
    }

    boolean isKdfOptionSet() {
        return kdfOptionSet;
    }

    /**
     * Builder for {@link ObfuscatorConfig}. {@link #build()} checks every value
     * and throws {@link IllegalArgumentException} for an invalid one.
     */
    public static final class Builder {
        private int saltLength = Obfuscator.DEFAULT_SALT_LENGTH;
        private String separator = Obfuscator.DEFAULT_SEPARATOR;
        private KdfParams kdf = KdfParams.defaultArgon2id();
        private boolean kdfOptionSet;

        private Builder() {
        }

        /**
         * Sets the salt length in bytes (16 to 255, default 16).
         *
         * @param saltLength The salt length
         * @return The builder
         */
        public Builder withSaltLength(int saltLength) {
            this.saltLength = saltLength;
            return this;
        }

        /**
         * Sets the separator (default {@code $}). It must not be empty and must not
         * contain a character of {@link #SEPARATOR_FORBIDDEN_CHARS}.
         *
         * @param separator The separator
         * @return The builder
         */
        public Builder withSeparator(String separator) {
            this.separator = separator;
            return this;
        }

        /**
         * Selects Argon2id with the given cost. This is the default KDF, with
         * {@link Obfuscator#DEFAULT_ARGON2ID_MEMORY_KIB}, {@link Obfuscator#DEFAULT_ARGON2ID_PASSES}
         * and {@link Obfuscator#DEFAULT_ARGON2ID_THREADS}. Passphrase mode only.
         *
         * @param memoryKiB Memory in KiB (19456 to 1048576)
         * @param passes Number of passes (1 to 16)
         * @param threads Number of lanes (1 to 16)
         * @return The builder
         */
        public Builder withArgon2id(int memoryKiB, int passes, int threads) {
            this.kdf = KdfParams.argon2id(memoryKiB, passes, threads);
            this.kdfOptionSet = true;
            return this;
        }

        /**
         * Selects PBKDF2-HMAC-SHA256. Use it where FIPS 140-3 approved algorithms
         * are required; otherwise prefer the Argon2id default. Passphrase mode only.
         *
         * @param iterations Number of iterations (600000 to 10000000)
         * @return The builder
         */
        public Builder withPBKDF2(int iterations) {
            this.kdf = KdfParams.pbkdf2(iterations);
            this.kdfOptionSet = true;
            return this;
        }

        /**
         * Checks the values and builds the configuration.
         *
         * @return The configuration
         * @throws IllegalArgumentException if a value is invalid
         */
        public ObfuscatorConfig build() {
            if (separator == null || separator.isEmpty()) {
                throw new IllegalArgumentException("invalid configuration: separator must not be empty");
            }
            for (int i = 0; i < separator.length(); i++) {
                if (SEPARATOR_FORBIDDEN_CHARS.indexOf(separator.charAt(i)) >= 0) {
                    throw new IllegalArgumentException("invalid configuration: separator \"" + separator
                            + "\" contains a character used in encoded fields (" + SEPARATOR_FORBIDDEN_CHARS + ")");
                }
            }
            if (saltLength < Obfuscator.MIN_SALT_LENGTH || saltLength > Obfuscator.MAX_SALT_LENGTH) {
                throw new IllegalArgumentException("invalid configuration: salt length " + saltLength
                        + " not in [" + Obfuscator.MIN_SALT_LENGTH + ", " + Obfuscator.MAX_SALT_LENGTH + "]");
            }
            try {
                kdf.validate();
            } catch (ObfuscatorException e) {
                throw new IllegalArgumentException("invalid configuration: " + e.getMessage(), e);
            }
            return new ObfuscatorConfig(this);
        }
    }
}

package rs.in.devlabs.obfuscator;

import java.math.BigInteger;

/**
 * One key derivation function and its cost parameters, as written in the KDF
 * field of an o2 string. Only the fields of the selected KDF are set, so two
 * values are equal when they encode to the same KDF field.
 */
final class KdfParams {

    static final String ARGON2ID = "argon2id";
    static final String PBKDF2_SHA256 = "pbkdf2-sha256";
    static final String HKDF_SHA256 = "hkdf-sha256";

    private final String id;
    private final int argon2MemoryKiB;
    private final int argon2Passes;
    private final int argon2Threads;
    private final int pbkdf2Iterations;

    private KdfParams(String id, int argon2MemoryKiB, int argon2Passes, int argon2Threads, int pbkdf2Iterations) {
        this.id = id;
        this.argon2MemoryKiB = argon2MemoryKiB;
        this.argon2Passes = argon2Passes;
        this.argon2Threads = argon2Threads;
        this.pbkdf2Iterations = pbkdf2Iterations;
    }

    static KdfParams argon2id(int memoryKiB, int passes, int threads) {
        return new KdfParams(ARGON2ID, memoryKiB, passes, threads, 0);
    }

    static KdfParams pbkdf2(int iterations) {
        return new KdfParams(PBKDF2_SHA256, 0, 0, 0, iterations);
    }

    static KdfParams hkdf() {
        return new KdfParams(HKDF_SHA256, 0, 0, 0, 0);
    }

    static KdfParams defaultArgon2id() {
        return argon2id(Obfuscator.DEFAULT_ARGON2ID_MEMORY_KIB,
                Obfuscator.DEFAULT_ARGON2ID_PASSES,
                Obfuscator.DEFAULT_ARGON2ID_THREADS);
    }

    String id() {
        return id;
    }

    int argon2MemoryKiB() {
        return argon2MemoryKiB;
    }

    int argon2Passes() {
        return argon2Passes;
    }

    int argon2Threads() {
        return argon2Threads;
    }

    int pbkdf2Iterations() {
        return pbkdf2Iterations;
    }

    /**
     * Reports whether the KDF takes a passphrase (true) or a raw key (false).
     */
    boolean needsPassphrase() {
        return !HKDF_SHA256.equals(id);
    }

    /**
     * Returns the canonical KDF field, for example {@code argon2id,m=65536,t=3,p=4}.
     */
    String encode() {
        if (ARGON2ID.equals(id)) {
            return id + ",m=" + argon2MemoryKiB + ",t=" + argon2Passes + ",p=" + argon2Threads;
        }
        if (PBKDF2_SHA256.equals(id)) {
            return id + ",i=" + pbkdf2Iterations;
        }
        return id;
    }

    /**
     * Checks the cost parameters against the bounds of the format.
     *
     * @throws ObfuscatorException with kind KDF_PARAMS_OUT_OF_RANGE or UNSUPPORTED_KDF
     */
    void validate() throws ObfuscatorException {
        if (ARGON2ID.equals(id)) {
            checkRange("argon2id memory (KiB)", argon2MemoryKiB,
                    Obfuscator.MIN_ARGON2ID_MEMORY_KIB, Obfuscator.MAX_ARGON2ID_MEMORY_KIB);
            checkRange("argon2id passes", argon2Passes,
                    Obfuscator.MIN_ARGON2ID_PASSES, Obfuscator.MAX_ARGON2ID_PASSES);
            checkRange("argon2id threads", argon2Threads,
                    Obfuscator.MIN_ARGON2ID_THREADS, Obfuscator.MAX_ARGON2ID_THREADS);
            return;
        }
        if (PBKDF2_SHA256.equals(id)) {
            checkRange("pbkdf2 iterations", pbkdf2Iterations,
                    Obfuscator.MIN_PBKDF2_ITERATIONS, Obfuscator.MAX_PBKDF2_ITERATIONS);
            return;
        }
        if (HKDF_SHA256.equals(id)) {
            return;
        }
        throw new ObfuscatorException(ObfuscatorException.Kind.UNSUPPORTED_KDF, "unsupported kdf");
    }

    private static void checkRange(String name, long value, long min, long max) throws ObfuscatorException {
        if (value < min || value > max) {
            throw new ObfuscatorException(ObfuscatorException.Kind.KDF_PARAMS_OUT_OF_RANGE,
                    name + " " + value + " not in [" + min + ", " + max + "]");
        }
    }

    /**
     * Parses and validates a KDF field read from untrusted input. Only the
     * canonical form that {@link #encode()} produces is accepted. The checks run
     * in the same order as in the Go reference, so each fault gives the same
     * error category: unknown id, shape, bounds, canonical form.
     *
     * @throws ObfuscatorException with kind UNSUPPORTED_KDF, INVALID_STRING or KDF_PARAMS_OUT_OF_RANGE
     */
    static KdfParams parse(String field) throws ObfuscatorException {
        String[] parts = Obfuscator.splitLiteral(field, ",");
        KdfParams params;

        if (ARGON2ID.equals(parts[0])) {
            if (parts.length != 4) {
                throw invalidField("argon2id needs 3 parameters");
            }
            long memory = parseParam(parts[1], "m", 32);
            long passes = parseParam(parts[2], "t", 32);
            long threads = parseParam(parts[3], "p", 8);
            params = argon2id(clampToInt(memory), clampToInt(passes), clampToInt(threads));
        } else if (PBKDF2_SHA256.equals(parts[0])) {
            if (parts.length != 2) {
                throw invalidField("pbkdf2-sha256 needs 1 parameter");
            }
            long iterations = parseParam(parts[1], "i", 31);
            params = pbkdf2(clampToInt(iterations));
        } else if (HKDF_SHA256.equals(parts[0])) {
            if (parts.length != 1) {
                throw invalidField("hkdf-sha256 takes no parameters");
            }
            params = hkdf();
        } else {
            throw new ObfuscatorException(ObfuscatorException.Kind.UNSUPPORTED_KDF, "unsupported kdf");
        }

        params.validate();
        if (!params.encode().equals(field)) {
            throw invalidField("not in canonical form");
        }
        return params;
    }

    /**
     * Values up to 32 bits are parsed; a value above Integer.MAX_VALUE is above
     * every upper bound, so clamping it keeps the out-of-range result.
     */
    private static int clampToInt(long value) {
        return (int) Math.min(value, Integer.MAX_VALUE);
    }

    /**
     * Parses one {@code name=value} pair with an unsigned decimal value of at most
     * {@code bits} bits, like Go's {@code strconv.ParseUint(value, 10, bits)}.
     * Leading zeros are accepted here and rejected later by the canonical-form check.
     */
    private static long parseParam(String pair, String name, int bits) throws ObfuscatorException {
        String prefix = name + "=";
        if (!pair.startsWith(prefix)) {
            throw invalidField("parameter " + name + " missing");
        }
        String value = pair.substring(prefix.length());
        if (value.isEmpty()) {
            throw invalidField("parameter " + name + " is empty");
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                throw invalidField("parameter " + name + " is not an unsigned decimal");
            }
        }
        BigInteger parsed = new BigInteger(value);
        if (parsed.bitLength() > bits) {
            throw invalidField("parameter " + name + " does not fit in " + bits + " bits");
        }
        return parsed.longValue();
    }

    private static ObfuscatorException invalidField(String reason) {
        return new ObfuscatorException(ObfuscatorException.Kind.INVALID_STRING, "parse kdf field: " + reason);
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof KdfParams)) {
            return false;
        }
        KdfParams that = (KdfParams) other;
        return id.equals(that.id)
                && argon2MemoryKiB == that.argon2MemoryKiB
                && argon2Passes == that.argon2Passes
                && argon2Threads == that.argon2Threads
                && pbkdf2Iterations == that.pbkdf2Iterations;
    }

    @Override
    public int hashCode() {
        return encode().hashCode();
    }

    @Override
    public String toString() {
        return encode();
    }
}

# IQooLogic Obfuscator for Java

## Introduction
The obfuscator library enables Java programs to encode and decode sensitive values, such as passwords and API keys, so that they are safer to store in configuration files.

It is the Java port of the Go package [`github.com/IQooLogic/obfuscator/v2`](https://github.com/IQooLogic/obfuscator). Both read and write the same strings.

Internally, it uses:
* **AES-256-GCM** for authenticated encryption.
* **Argon2id (default):** a memory-hard key derivation function (KDF) that derives the encryption key from a passphrase and a random salt.
* **PBKDF2-HMAC-SHA256 (optional):** for deployments that require FIPS 140-3 approved algorithms.
* **HKDF-SHA256 (raw-key mode):** for callers that already have a random 32-byte key, for example from a KMS.
* **Random salt and nonce:** a 16-byte salt and a 12-byte nonce for each obfuscation.

## Output format

```
$o2$<kdf>$<salt>$<nonce>$<ciphertext>
```

Example: `$o2$argon2id,m=65536,t=3,p=4$<salt>$<nonce>$<ciphertext>`

* `o2` is the format version. Strings in the legacy format `o1` (written by jfuscator 1.x) still decrypt.
* `<kdf>` names the key derivation function and its cost parameters. The defaults can change in later releases without breaking stored strings, because every string records how its key was made.
* `<salt>`, `<nonce>` and `<ciphertext>` are standard base64 with padding.
* The version, KDF field and salt are authenticated by GCM. Any change to them makes decryption fail.
* The separator (default `$`) is configurable. It must not be empty and must not contain a character used in encoded fields: `A-Z a-z 0-9 + / = , -`.

The byte-level format is defined in the Go repository: `docs/specs/20261204_obfuscated-string-format.md`. The shared test vectors (`src/test/resources/vectors.json`) are an unchanged copy of `testdata/vectors.json` from Go commit `5c9af1d`.

The output is non-deterministic: the same text and passphrase give a different string on every call, because the salt and nonce are random.

## Installation

### Maven
```xml
<dependency>
    <groupId>rs.in.devlabs</groupId>
    <artifactId>jfuscator</artifactId>
    <version>2.0.0</version>
</dependency>
```

### Gradle
```groovy
implementation 'rs.in.devlabs:jfuscator:2.0.0'
```

The library depends on Bouncy Castle (`org.bouncycastle:bcprov-jdk18on`) for Argon2id, HKDF, and PBKDF2 over raw passphrase bytes.

## Usage

### Passphrase (Argon2id default)
```java
import rs.in.devlabs.obfuscator.Obfuscator;
import rs.in.devlabs.obfuscator.ObfuscatorException;
import java.nio.charset.StandardCharsets;

public class Example {
    public static void main(String[] args) throws ObfuscatorException {
        byte[] passphrase = "randompassphrase".getBytes(StandardCharsets.UTF_8);
        Obfuscator obfuscator = new Obfuscator(passphrase);

        String obfuscated = obfuscator.obfuscate("simple text or password");
        String plain = obfuscator.unobfuscate(obfuscated);
    }
}
```

### Custom configuration
```java
ObfuscatorConfig config = ObfuscatorConfig.builder()
        .withSaltLength(32)          // 16 to 255, default 16
        .withSeparator("#")          // default "$"
        .withArgon2id(131072, 3, 4)  // memory KiB, passes, lanes
        .build();
Obfuscator obfuscator = new Obfuscator(passphrase, config);
```

### Raw 32-byte key
```java
Obfuscator obfuscator = Obfuscator.newWithKey(keyFromKms);
```

## Choosing a key derivation function

| Constructor / option | KDF | Use when |
|----------------------|-----|----------|
| `new Obfuscator(passphrase)` | Argon2id, 64 MiB, 3 passes, 4 lanes | Default. Best resistance to passphrase guessing. |
| `builder().withArgon2id(m, t, p)` | Argon2id with your cost | You need a different memory or time budget. |
| `builder().withPBKDF2(600000)` | PBKDF2-HMAC-SHA256 | FIPS 140-3 approved algorithms are required (Argon2 is not approved). |
| `Obfuscator.newWithKey(key)` | HKDF-SHA256 | You have a random 32-byte key. Fast; no passphrase guessing is possible. |

Cost bounds (applied to new strings and to strings read by `unobfuscate`):

| Parameter | Min | Max |
|-----------|-----|-----|
| Argon2id memory (KiB) | 19,456 | 1,048,576 |
| Argon2id passes | 1 | 16 |
| Argon2id lanes | 1 | 16 |
| PBKDF2 iterations | 600,000 | 10,000,000 |
| Salt length (bytes) | 16 | 255 |

The upper bounds stop a crafted string from forcing huge memory or CPU use.

With the default settings, each `obfuscate` and `unobfuscate` call uses 64 MiB of memory and takes tens to hundreds of milliseconds. This is intentional: it makes passphrase guessing expensive. For high call rates, use `newWithKey`.

## Errors

* Invalid configuration (null or empty passphrase, key not 32 bytes, KDF option with `newWithKey`, invalid separator, salt length outside 16 to 255, KDF cost out of bounds) throws `IllegalArgumentException` at construction.
* `unobfuscate` and `needsUpgrade` throw `ObfuscatorException`. `getKind()` gives the category: `INVALID_STRING`, `UNSUPPORTED_VERSION`, `UNSUPPORTED_KDF`, `KDF_PARAMS_OUT_OF_RANGE`, `SECRET_MISMATCH`, `DECRYPT_FAILED` (wrong secret or tampered string), or `CRYPTO_FAILURE` (the Java crypto runtime failed).

## Post-quantum readiness

The library uses only symmetric cryptography, so Shor's algorithm (which breaks RSA and elliptic-curve keys) does not apply. Grover's algorithm roughly halves the strength of symmetric keys and hashes: AES-256 and SHA-256 keep about 128-bit security, which is sufficient.

The weakest point against any attacker, classical or quantum, is the passphrase. The library addresses this with a memory-hard KDF (Argon2id) by default, a self-describing format so that the KDF and its cost can change without breaking stored data, and 16-byte minimum salts. A strong, high-entropy passphrase (or a random key with `newWithKey`) is still the most important factor.

## Migrating from 1.x and o1

Strings in format `o1` (PBKDF2-SHA256 with 1,000 iterations) still decrypt. To upgrade them:

```java
if (obfuscator.needsUpgrade(stored)) {
    String plain = obfuscator.unobfuscate(stored);
    stored = obfuscator.obfuscate(plain);
}
```

`needsUpgrade` also returns true for `o2` strings made with another KDF, another KDF cost, or a shorter salt than the current configuration.

**Rollout order:** jfuscator 1.x cannot read `o2` strings. Upgrade every reader before any writer.

**Breaking changes in 2.0.0:**

* `obfuscate` writes `o2`. `VERSION` is now `"o2"`; `VERSION_V1` and `VERSION_V2` name both formats. `DEFAULT_SALT_LENGTH` is now 16.
* `ObfuscatorConfig` is immutable and does not hold the passphrase: use `ObfuscatorConfig.builder()` instead of `builder(passphrase)`. The setters are removed.
* Invalid configuration fails at `build()` or at construction: empty passphrase, salt length below 16, or a separator that contains a character used in encoded fields.
* Input to `unobfuscate` must start with the separator.
* `ObfuscatorException` has a `getKind()` category; its constructors take a `Kind`.
* The passphrase is used as raw bytes. jfuscator 1.x converted it through `String`, so `o1` strings made with a passphrase that is not valid UTF-8 do not decrypt.

## Requirements
- Java 8 or higher at runtime.
- To build: a JDK that supports `--release 8`. The build compiles with `--release 8`, so the classes run on Java 8 and the compiler rejects APIs that Java 8 does not have. The build is tested on JDK 21, 25, 26, 27 and 28 (early access).
- javac prints "source value 8 is obsolete and will be removed in a future release" (on JDK 21 to 28). When a JDK drops release 8, build with an older JDK.

## License
The obfuscator package is licensed under the MIT license.
Please see the LICENSE file for details.

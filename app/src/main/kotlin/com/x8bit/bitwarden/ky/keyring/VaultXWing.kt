package com.x8bit.bitwarden.ky.keyring

import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters
import org.bouncycastle.pqc.crypto.xwing.XWingPublicKeyParameters
import java.io.Closeable
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Post-quantum hybrid X-Wing (ML-KEM-768 + X25519, HPKE KEM 0x647A) sealing matching
 * `github.com/Busnes-app/ky-primitives/xwing` and `KyMessages-for-Android`:
 *
 * Wire format: `version (0x01) || enc (1120 B) || AES-256-GCM ciphertext (len(msg) + 16 B)`.
 */
@Suppress("MagicNumber")
object VaultXWing {
    const val SEED_BYTES = 32
    const val PUBLIC_KEY_BYTES = 1184 + 32
    const val ENCAPSULATION_BYTES = 1088 + 32
    const val VERSION: Byte = 1
    const val OVERHEAD = 1 + ENCAPSULATION_BYTES + 16

    private val ID_LABEL = "ky/xwing/1/key-id\u0000".toByteArray(Charsets.UTF_8)
    private val random = SecureRandom()

    private fun newHpke(): HPKE = HPKE(
        HPKE.mode_base,
        HPKE.kem_X_WING,
        HPKE.kdf_HKDF_SHA256,
        HPKE.aead_AES_GCM256,
    )

    /**
     * Ephemeral X-Wing private key holder whose owned [seedBytes] copy can be zeroed and whose
     * underlying BouncyCastle key pair reference is dropped via [wipe].
     */
    class PrivateKey internal constructor(
        private val seedBytes: ByteArray,
        keyPair: AsymmetricCipherKeyPair,
    ) : Closeable {
        private var keyPair: AsymmetricCipherKeyPair? = keyPair

        val publicKey: PublicKey = PublicKey(newHpke().serializePublicKey(keyPair.public))
        val seed: ByteArray get() = seedBytes.clone()

        /**
         * Zeroes the owned seed byte buffer and drops the key pair reference.
         */
        fun wipe() {
            seedBytes.fill(0)
            keyPair = null
        }

        override fun close() {
            wipe()
        }

        internal fun requireKeyPair(): AsymmetricCipherKeyPair =
            keyPair ?: throw IllegalStateException("xwing: private key has been wiped")

        internal fun seedRefForTest(): ByteArray = seedBytes

        internal fun keyPairForTest(): AsymmetricCipherKeyPair? = keyPair
    }

    /**
     * Encoded X-Wing public key wrapper.
     */
    class PublicKey internal constructor(private val encoded: ByteArray) {
        val bytes: ByteArray get() = encoded.clone()

        val id: String
            get() {
                val md = MessageDigest.getInstance("SHA-256")
                md.update(ID_LABEL)
                md.update(encoded)
                return md.digest().joinToString("") { "%02x".format(it) }
            }
    }

    /**
     * Generates a fresh random X-Wing key pair and zeroes the temporary seed array.
     */
    fun generate(): PrivateKey {
        val seed = ByteArray(SEED_BYTES)
        return try {
            random.nextBytes(seed)
            fromSeed(seed)
        } finally {
            seed.fill(0)
        }
    }

    /**
     * Derives an X-Wing key pair from a 32-byte [seed].
     */
    @Suppress("TooGenericExceptionCaught")
    fun fromSeed(seed: ByteArray): PrivateKey {
        require(seed.size == SEED_BYTES) {
            "xwing: seed must be exactly $SEED_BYTES bytes"
        }
        val seedCopy = seed.clone()
        val priv = try {
            XWingPrivateKeyParameters(seedCopy)
        } catch (e: Exception) {
            seedCopy.fill(0)
            throw e
        }
        val kp = AsymmetricCipherKeyPair(priv.publicKeyParameters, priv)
        return PrivateKey(seedCopy, kp)
    }

    /**
     * Validates and wraps a serialized X-Wing public key.
     */
    fun parsePublicKey(bytes: ByteArray): PublicKey {
        require(bytes.size == PUBLIC_KEY_BYTES) {
            "xwing: public key must be exactly $PUBLIC_KEY_BYTES bytes"
        }
        XWingPublicKeyParameters(bytes)
        return PublicKey(bytes.clone())
    }

    /**
     * Seals [plaintext] to [publicKey] using HPKE base mode with [info] and optional [aad].
     */
    fun seal(
        publicKey: PublicKey,
        info: ByteArray,
        aad: ByteArray?,
        plaintext: ByteArray,
    ): ByteArray {
        require(info.isNotEmpty() && info[0] != 0.toByte()) {
            "xwing: info must start with a non-empty caller label"
        }
        val hpke = newHpke()
        val pubParam = hpke.deserializePublicKey(publicKey.bytes)
        val ctx = hpke.setupBaseS(pubParam, info)
        val ct = ctx.seal(aad ?: ByteArray(0), plaintext)
        val enc = ctx.encapsulation
        require(enc.size == ENCAPSULATION_BYTES) {
            "xwing: unexpected encapsulation size ${enc.size}"
        }
        val out = ByteArray(1 + enc.size + ct.size)
        out[0] = VERSION
        System.arraycopy(enc, 0, out, 1, enc.size)
        System.arraycopy(ct, 0, out, 1 + enc.size, ct.size)
        return out
    }

    /**
     * Opens [sealed] with [privateKey], zeroing intermediate encapsulation and ciphertext slices.
     */
    @Suppress("TooGenericExceptionCaught", "SwallowedException")
    fun open(
        privateKey: PrivateKey,
        info: ByteArray,
        aad: ByteArray?,
        sealed: ByteArray,
    ): ByteArray {
        require(info.isNotEmpty() && info[0] != 0.toByte()) {
            "xwing: info must start with a non-empty caller label"
        }
        require(sealed.size >= OVERHEAD && sealed[0] == VERSION) {
            "xwing: message does not open"
        }
        val kp = privateKey.requireKeyPair()
        val enc = sealed.copyOfRange(1, 1 + ENCAPSULATION_BYTES)
        val ct = sealed.copyOfRange(1 + ENCAPSULATION_BYTES, sealed.size)
        return try {
            val hpke = newHpke()
            val ctx = hpke.setupBaseR(enc, kp, info)
            ctx.open(aad ?: ByteArray(0), ct)
        } catch (_: Exception) {
            throw IllegalArgumentException("xwing: message does not open")
        } finally {
            enc.fill(0)
            ct.fill(0)
        }
    }
}

package cl.inacap.otsecaccesscontrol

import android.util.Base64
import org.mindrot.jbcrypt.BCrypt
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

object SecurityUtils {

    // 1. CONTRASEÑAS EN REPOSO: Salt aleatorio + bcrypt (factor de costo 10)
    fun generateSalt(): String = BCrypt.gensalt(10)

    fun hashPassword(password: String, salt: String): String = BCrypt.hashpw(password, salt)

    fun verifyPassword(plainPassword: String, storedHash: String): Boolean {
        return try {
            BCrypt.checkpw(plainPassword, storedHash)
        } catch (_: Exception) {
            false
        }
    }

    // 2. CIFRADO AES-256-CBC (32 bytes = 256 bits) con IV aleatorio de 16 bytes por trama/registro
    private val TRANSIT_KEY = "OTSecIndustrialKey2026_ISO27400!".toByteArray(Charsets.UTF_8)
    private val STORAGE_KEY = "OTSecSQLiteAtRestKey2026_AES256!".toByteArray(Charsets.UTF_8)

    private fun encryptAes256(plainText: String, key: ByteArray): String {
        val iv = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        val encrypted = cipher.doFinal(plainText.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(iv + encrypted, Base64.NO_WRAP)
    }

    private fun decryptAes256(cipherText: String, key: ByteArray): String {
        val combined = Base64.decode(cipherText, Base64.NO_WRAP)
        require(combined.size >= 32 && (combined.size - 16) % 16 == 0) {
            "Trama AES-256 inválida o incompleta"
        }
        val iv = combined.copyOfRange(0, 16)
        val encrypted = combined.copyOfRange(16, combined.size)
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return String(cipher.doFinal(encrypted), Charsets.UTF_8)
    }

    // Datos en tránsito (App <-> ESP32 y respaldo Android-Android)
    fun encryptInTransit(plainText: String): String = encryptAes256(plainText, TRANSIT_KEY)
    fun decryptInTransit(cipherText: String): String = decryptAes256(cipherText, TRANSIT_KEY)

    // Datos en reposo (tabla access_logs en SQLite)
    fun encryptAtRest(plainText: String): String = encryptAes256(plainText, STORAGE_KEY)
    fun decryptAtRest(cipherText: String): String = decryptAes256(cipherText, STORAGE_KEY)

    // 3. POLÍTICA DE CONTRASEÑAS SEGURAS
    fun isStrongPassword(password: String): Boolean {
        val weakPins = listOf("1234", "5678", "0000", "1111", "123456", "12345678", "admin", "password")
        if (password.lowercase() in weakPins) return false
        if (password.length < 8) return false
        return password.any { it.isUpperCase() } &&
                password.any { it.isLowerCase() } &&
                password.any { it.isDigit() }
    }
}
package io.github.blancatora.aropass.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import io.github.blancatora.aropass.R
import io.github.blancatora.aropass.i18n.AppLocaleManager
import java.security.InvalidKeyException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

object BiometricVaultHelper {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "aropass_biometric_master_v1"
    private const val PREFS_NAME = "aropass_biometric_prefs"
    private const val KEY_CT = "ct_b64"
    private const val KEY_IV = "iv_b64"
    private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private fun loadKeyStore(): KeyStore =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    fun canUseBiometrics(context: Context): Boolean =
        BiometricManager.from(context).canAuthenticate(
            BiometricManager.Authenticators.BIOMETRIC_STRONG,
        ) == BiometricManager.BIOMETRIC_SUCCESS

    fun isEnrolled(context: Context): Boolean {
        val sp = prefs(context)
        val ct = sp.getString(KEY_CT, null)
        val iv = sp.getString(KEY_IV, null)
        if (ct.isNullOrBlank() || iv.isNullOrBlank()) {
            return false
        }
        return runCatching { loadKeyStore().containsAlias(KEY_ALIAS) }.getOrDefault(false)
    }

    fun clearEnrollment(context: Context) {
        prefs(context).edit().remove(KEY_CT).remove(KEY_IV).apply()
        runCatching {
            val ks = loadKeyStore()
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
        }
    }

    private fun generateFreshBiometricKey(): SecretKey {
        runCatching {
            val ks = loadKeyStore()
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
        }

        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(builder.build())
        return generator.generateKey()
    }

    fun enrollWithBiometricPrompt(
        activity: FragmentActivity,
        masterPassword: String,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) {
        val resCtx = AppLocaleManager.localizedContext(activity)
        if (masterPassword.isEmpty()) {
            onError(resCtx.getString(R.string.err_biometric_master_required))
            return
        }
        if (!canUseBiometrics(activity)) {
            onError(resCtx.getString(R.string.err_biometric_unavailable))
            return
        }

        val cipher = runCatching {
            val key = generateFreshBiometricKey()
            Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, key)
            }
        }.getOrElse { err ->
            clearEnrollment(activity)
            onError(err.message ?: resCtx.getString(R.string.err_biometric_keystore_init))
            return
        }

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(resCtx.getString(R.string.biometric_enroll_title))
            .setSubtitle(resCtx.getString(R.string.biometric_enroll_subtitle))
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText(resCtx.getString(R.string.action_cancel))
            .build()

        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    clearEnrollment(activity)
                    onError(errString.toString())
                }

                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = result.cryptoObject?.cipher
                    if (authedCipher == null) {
                        clearEnrollment(activity)
                        onError(resCtx.getString(R.string.err_biometric_no_cipher))
                        return
                    }
                    val plainBytes = masterPassword.toByteArray(Charsets.UTF_8)
                    try {
                        val encrypted = authedCipher.doFinal(plainBytes)
                        val iv = authedCipher.iv
                        prefs(activity).edit()
                            .putString(KEY_CT, Base64.encodeToString(encrypted, Base64.NO_WRAP))
                            .putString(KEY_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
                            .apply()
                        onSuccess()
                    } catch (err: Exception) {
                        clearEnrollment(activity)
                        onError(err.message ?: resCtx.getString(R.string.err_biometric_encrypt_failed))
                    } finally {
                        plainBytes.fill(0)
                    }
                }
            },
        )

        prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
    }

    fun unlockWithBiometricPrompt(
        activity: FragmentActivity,
        onPasswordRecovered: (String) -> Unit,
        onError: (String) -> Unit,
    ) {
        val resCtx = AppLocaleManager.localizedContext(activity)
        val sp = prefs(activity)
        val ctB64 = sp.getString(KEY_CT, null)
        val ivB64 = sp.getString(KEY_IV, null)
        if (ctB64.isNullOrBlank() || ivB64.isNullOrBlank()) {
            clearEnrollment(activity)
            onError(resCtx.getString(R.string.err_biometric_not_configured))
            return
        }

        val cipher = try {
            val ks = loadKeyStore()
            val secretKey = ks.getKey(KEY_ALIAS, null) as? SecretKey
            if (secretKey == null) {
                clearEnrollment(activity)
                onError(resCtx.getString(R.string.err_biometric_key_missing))
                return
            }
            val iv = Base64.decode(ivB64, Base64.NO_WRAP)
            Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            }
        } catch (_: KeyPermanentlyInvalidatedException) {
            clearEnrollment(activity)
            onError(resCtx.getString(R.string.err_biometric_changed))
            return
        } catch (_: InvalidKeyException) {
            clearEnrollment(activity)
            onError(resCtx.getString(R.string.err_biometric_invalid))
            return
        } catch (err: Exception) {
            clearEnrollment(activity)
            onError(err.message ?: resCtx.getString(R.string.err_biometric_decrypt_prep))
            return
        }

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(resCtx.getString(R.string.biometric_unlock_title))
            .setSubtitle(resCtx.getString(R.string.biometric_unlock_subtitle))
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText(resCtx.getString(R.string.biometric_use_master_password))
            .build()

        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError(errString.toString())
                }

                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = result.cryptoObject?.cipher
                    if (authedCipher == null) {
                        onError(resCtx.getString(R.string.err_biometric_no_cipher))
                        return
                    }
                    var plainBytes: ByteArray? = null
                    try {
                        val ciphertext = Base64.decode(ctB64, Base64.NO_WRAP)
                        plainBytes = authedCipher.doFinal(ciphertext)
                        val recovered = String(plainBytes, Charsets.UTF_8)
                        onPasswordRecovered(recovered)
                    } catch (err: Exception) {
                        clearEnrollment(activity)
                        onError(err.message ?: resCtx.getString(R.string.err_biometric_decrypt_failed))
                    } finally {
                        plainBytes?.fill(0)
                    }
                }
            },
        )

        prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
    }
}

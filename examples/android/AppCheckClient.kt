// Reference Android client for a server running the `app-check` library.
//
// Copy this file and PlayIntegrity.kt into the app and change the package. Needs minSdk 24
// and the Play Integrity library (see PlayIntegrity.kt). Every method blocks on network,
// Keystore or Play work: call them from a background thread or dispatcher, never from the
// main thread.
//
// Two ways to attest, chosen by the constructor to match the one flow the server is configured
// for; tokens are refreshed the same way after either:
//
//   // Play Integrity, the default (server: `android.playIntegrity`).
//   val appCheck = AppCheckClient(context, "https://api.example.com/app-check")
//
//   // Play Integrity with standard requests (server: `android.playIntegrity.googleApi`).
//   val appCheck = AppCheckClient(context, baseUrl, attestation = Attestation.PlayIntegrity(StandardPlayIntegrity(context, 123456789012L)))
//
//   // Hardware key attestation (server: `android.keyAttestation` instead), for apps that also run without Google Play.
//   val appCheck = AppCheckClient(context, baseUrl, attestation = Attestation.KeyAttestation)
//
//   // With OkHttp:
//   val client = OkHttpClient.Builder().addInterceptor { chain ->
//       val request = chain.request()
//       val body = request.body?.let { Buffer().also(it::writeTo).readByteArray() }
//       val query = request.url.encodedQuery?.takeIf { it.isNotEmpty() }
//       val pathAndQuery = request.url.encodedPath + (query?.let { "?$it" } ?: "")
//       val signed = request.newBuilder()
//       appCheck.headers(request.method, pathAndQuery, body).forEach { (name, value) -> signed.header(name, value) }
//       chain.proceed(signed.build())
//   }.build()
//   // On a 401 whose error code starts with "token_": call invalidateToken() and retry once.
//
// Emulators cannot attest. Give debug builds a debug token that the development
// server lists in `debugTokens`, and never ship one in a release build:
//
//   val debugToken = if (BuildConfig.DEBUG) BuildConfig.APP_CHECK_DEBUG_TOKEN.ifEmpty { null } else null
//   val appCheck = AppCheckClient(context, "https://dev.example.com/app-check", debugToken)

package com.example.appcheck

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.GeneralSecurityException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

/** An error answered by the server: `{ "error": { "code": ... } }` with a non-200 status. */
class AppCheckServerException(val status: Int, val code: String) : Exception("app check failed: $code (HTTP $status)")

/**
 * Gets a Play Integrity token whose nonce (classic request) or request hash (standard
 * request) is [requestHash]. Blocking. Implementations are in PlayIntegrity.kt.
 */
fun interface IntegrityTokenProvider {
    fun requestToken(requestHash: String): String
}

/** How the client registers its device key. */
sealed interface Attestation {
    /** A Play Integrity verdict bound to the device key: the standard flow. */
    class PlayIntegrity(val provider: IntegrityTokenProvider) : Attestation

    /** The Keystore's certificate chain for the device key. Needs no Google Play. */
    data object KeyAttestation : Attestation
}

/**
 * @param baseUrl where the server mounts the exchange routes, e.g. `https://api.example.com/app-check`.
 * @param debugToken for debug builds on emulators and CI only; takes precedence over attestation.
 * @param attestation the attestation flow; Play Integrity with classic requests by default.
 */
class AppCheckClient(
    context: Context,
    baseUrl: String,
    private val debugToken: String? = null,
    private val attestation: Attestation = Attestation.PlayIntegrity(ClassicPlayIntegrity(context)),
) {
    private val baseUrl = baseUrl.trimEnd('/')
    private val preferences = context.applicationContext.getSharedPreferences("app_check", Context.MODE_PRIVATE)
    private val keyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    /**
     * Guards the token and the device key together. Requests are signed under the read
     * lock, so they are signed in parallel; a refresh, which may replace the key, takes the
     * write lock. A request is therefore never signed with a key its token is not bound to.
     */
    private val lock = ReentrantReadWriteLock()

    private var token: String? = null
    private var refreshAt = 0L

    /** Server clock minus device clock, in seconds. Proof timestamps are in server time. */
    @Volatile
    private var clockOffset = 0L

    /** A valid token, fetched or refreshed as needed. Concurrent callers share one refresh. */
    fun currentToken(): String {
        lock.read { token?.let { if (serverNow() < refreshAt) return it } }
        lock.write {
            // Another thread may have refreshed while this one waited for the lock.
            token?.let { if (serverNow() < refreshAt) return it }
            val exchange = if (debugToken != null) {
                post("debug", JSONObject().put("debugToken", debugToken).put("platform", "android"))
            } else {
                exchangeWithDeviceKey()
            }
            val fresh = exchange.getString("token")
            val expiresAt = exchange.getLong("expiresAt")
            val expiresIn = exchange.getLong("expiresIn")
            clockOffset = expiresAt - expiresIn - System.currentTimeMillis() / 1000
            refreshAt = expiresAt - minOf(REFRESH_MARGIN_SECONDS, expiresIn / 2)
            token = fresh
            return fresh
        }
    }

    /** Forget the cached token. Call after the API answers 401 with a `token_*` code, then retry once. */
    fun invalidateToken() {
        lock.write { token = null }
    }

    /**
     * The headers to send with one API request: the token, plus a signature by the
     * device key over the method, path, time and body when the server requires proofs.
     *
     * @param pathAndQuery exactly what goes on the wire, percent-encoded, e.g. `/api/orders?page=2`.
     */
    fun headers(method: String, pathAndQuery: String, body: ByteArray? = null): Map<String, String> {
        val digest = base64(MessageDigest.getInstance("SHA-256").digest(body ?: ByteArray(0)))
        while (true) {
            currentToken()
            val headers = lock.read {
                // Read again under the lock: another thread may have invalidated or replaced it.
                val current = token?.takeIf { serverNow() < refreshAt } ?: return@read null
                // Debug tokens are not bound to a device key.
                val privateKey = (if (debugToken == null) devicePrivateKey() else null)
                    ?: return@read mapOf(TOKEN_HEADER to current)
                val timestamp = serverNow()
                val message = "app-check-proof:v1\n${method.uppercase()}\n$pathAndQuery\n$timestamp\n$digest"
                val signature = base64(sign(privateKey, message.toByteArray()))
                mapOf(TOKEN_HEADER to current, PROOF_HEADER to "$timestamp.$digest.$signature")
            }
            if (headers != null) return headers
        }
    }

    private fun exchangeWithDeviceKey(): JSONObject {
        val keyId = preferences.getString(PREF_KEY_ID, null)
        val privateKey = devicePrivateKey()
        if (keyId != null && privateKey != null) {
            try {
                val challenge = challenge()
                val signature = base64(sign(privateKey, challenge.toByteArray()))
                return post(
                    "android/assert",
                    JSONObject().put("keyId", keyId).put("challenge", challenge).put("signature", signature),
                )
            } catch (error: AppCheckServerException) {
                // The server forgot the key, or it is due for its periodic re-attestation.
                if (error.code != "unknown_key" && error.code != "reattestation_required") throw error
            } catch (error: GeneralSecurityException) {
                // The key is no longer usable on this device: replace it.
            }
        }
        return attest()
    }

    /** Registers a new device key, through whichever flow this client was built for. */
    private fun attest(): JSONObject {
        val exchange = when (attestation) {
            is Attestation.PlayIntegrity -> attestWithPlayIntegrity(attestation.provider)
            Attestation.KeyAttestation -> attestWithKeyAttestation()
        }
        preferences.edit().putString(PREF_KEY_ID, exchange.getString("keyId")).apply()
        return exchange
    }

    /**
     * Play Integrity: a new Keystore key, and a Play Integrity verdict bound to it and to the
     * server's challenge. Play errors (no Play Store, network, quota) propagate from
     * the provider: retry later with backoff.
     */
    private fun attestWithPlayIntegrity(provider: IntegrityTokenProvider): JSONObject {
        val challenge = challenge()
        val publicKey = generateDeviceKey(attestationChallenge = null).encoded
        val integrityToken = provider.requestToken(playIntegrityRequestHash(challenge, publicKey))
        val privateKey = devicePrivateKey() ?: throw GeneralSecurityException("the new device key is not in the Keystore")
        return post(
            "android/play-integrity",
            JSONObject()
                .put("challenge", challenge)
                .put("integrityToken", integrityToken)
                .put("publicKey", base64(publicKey))
                .put("signature", base64(sign(privateKey, challenge.toByteArray()))),
        )
    }

    /**
     * Key attestation: a new hardware key whose certificate chain carries the server's challenge.
     * `generateKeyPair` throws `java.security.ProviderException` on devices that cannot
     * attest, and when a device has temporarily run out of remotely provisioned
     * attestation keys (it fetches more when online): let it propagate and retry later.
     */
    private fun attestWithKeyAttestation(): JSONObject {
        val challenge = challenge()
        generateDeviceKey(attestationChallenge = challenge.toByteArray())
        val chain = keyStore.getCertificateChain(KEY_ALIAS)
            ?: throw GeneralSecurityException("the device produced no attestation certificate chain")
        val certificates = JSONArray()
        chain.forEach { certificates.put(base64(it.encoded)) }
        return post("android/key-attestation", JSONObject().put("challenge", challenge).put("certificateChain", certificates))
    }

    /** Replaces the device key. Its certificate chain carries [attestationChallenge] when one is given. */
    private fun generateDeviceKey(attestationChallenge: ByteArray?): PublicKey {
        preferences.edit().remove(PREF_KEY_ID).apply()
        keyStore.deleteEntry(KEY_ALIAS)
        val spec = KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
        if (attestationChallenge != null) spec.setAttestationChallenge(attestationChallenge)
        return KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE).run {
            initialize(spec.build())
            generateKeyPair().public
        }
    }

    /**
     * The Play Integrity nonce / request hash, as the server's `playIntegrityRequestHash` computes it:
     * base64url (unpadded) SHA-256 of "app-check:play-integrity:v1\n" + challenge + "\n", then the key's SubjectPublicKeyInfo.
     */
    private fun playIntegrityRequestHash(challenge: String, publicKey: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update("app-check:play-integrity:v1\n$challenge\n".toByteArray(Charsets.UTF_8))
        digest.update(publicKey)
        return Base64.encodeToString(digest.digest(), Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
    }

    private fun challenge(): String = post("challenge", JSONObject()).getString("challenge")

    /** `null` when there is no key yet, or the stored one did not survive (restored backup, cleared credentials). */
    private fun devicePrivateKey(): PrivateKey? = try {
        keyStore.getKey(KEY_ALIAS, null) as? PrivateKey
    } catch (error: GeneralSecurityException) {
        null
    }

    private fun sign(privateKey: PrivateKey, message: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").run {
            initSign(privateKey)
            update(message)
            sign()
        }

    private fun serverNow(): Long = System.currentTimeMillis() / 1000 + clockOffset

    private fun base64(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.NO_WRAP)

    private fun post(route: String, body: JSONObject): JSONObject {
        val connection = URL("$baseUrl/$route").openConnection() as HttpURLConnection
        try {
            connection.requestMethod = "POST"
            connection.connectTimeout = TIMEOUT_MILLIS
            connection.readTimeout = TIMEOUT_MILLIS
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/json")
            connection.outputStream.use { it.write(body.toString().toByteArray()) }

            val status = connection.responseCode
            val stream = if (status == HttpURLConnection.HTTP_OK) connection.inputStream else connection.errorStream
            val text = stream?.use { it.readBytes().toString(Charsets.UTF_8) }.orEmpty()
            if (status != HttpURLConnection.HTTP_OK) {
                val code = try {
                    JSONObject(text).getJSONObject("error").getString("code")
                } catch (error: JSONException) {
                    "unknown"
                }
                throw AppCheckServerException(status, code)
            }
            return JSONObject(text)
        } finally {
            connection.disconnect()
        }
    }

    private companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val KEY_ALIAS = "app_check_device_key"
        const val PREF_KEY_ID = "keyId"
        const val TOKEN_HEADER = "X-App-Check"
        const val PROOF_HEADER = "X-App-Check-Proof"
        const val TIMEOUT_MILLIS = 15_000

        /** Refresh this long before the token expires (or halfway through a shorter-lived token). */
        const val REFRESH_MARGIN_SECONDS = 300L
    }
}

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
//   // Play Integrity plus the device key's certificate chain (server: `android.playIntegrity.hardwareKey`).
//   val appCheck = AppCheckClient(context, baseUrl, attestation = Attestation.PlayIntegrity(ClassicPlayIntegrity(context), attestKey = true))
//
//   // Hardware key attestation (server: `android.keyAttestation` instead), for apps that also run without Google Play.
//   val appCheck = AppCheckClient(context, baseUrl, attestation = Attestation.KeyAttestation)
//
//   // With OkHttp. A network interceptor signs every attempt, including OkHttp's own retries and
//   // redirects, so each carries a fresh proof for the URL it actually goes to, and for the
//   // Authorization header it carries (set by an application interceptor or an Authenticator):
//   val client = OkHttpClient.Builder().addNetworkInterceptor { chain ->
//       val request = chain.request()
//       val body = request.body?.let { Buffer().also(it::writeTo).readByteArray() }
//       val url = request.url
//       val query = url.encodedQuery?.takeIf { it.isNotEmpty() }
//       val pathAndQuery = url.encodedPath + (query?.let { "?$it" } ?: "")
//       val host = (if (':' in url.host) "[${url.host}]" else url.host) + ":${url.port}"
//       val signed = request.newBuilder()
//       // The bytes just read are the ones sent: a one-shot body cannot be written a second time.
//       if (body != null) signed.method(request.method, body.toRequestBody(request.body?.contentType()))
//       appCheck.headers(host, request.method, pathAndQuery, body, request.header("Authorization"))
//           .forEach { (name, value) -> signed.header(name, value) }
//       chain.proceed(signed.build())
//   }.build()
//   // On a 401 whose error code starts with "token_", or is "proof_invalid" (the device clock may have
//   // jumped since the last refresh): call invalidateToken() and retry once.
//
// Emulators cannot attest. Give debug builds a debug token that the development
// server lists in `debugTokens`, and never ship one in a release build:
//
//   val debugToken = if (BuildConfig.DEBUG) BuildConfig.APP_CHECK_DEBUG_TOKEN.ifEmpty { null } else null
//   val appCheck = AppCheckClient(context, "https://dev.example.com/app-check", debugToken)

package com.example.appcheck

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.GeneralSecurityException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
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
    /**
     * A Play Integrity verdict bound to the device key: the standard flow.
     *
     * @param attestKey also send the device key's certificate chain, so the server can check that the
     * key is held by the secure hardware. Required when the server sets `android.playIntegrity.hardwareKey`.
     */
    class PlayIntegrity(val provider: IntegrityTokenProvider, val attestKey: Boolean = false) : Attestation

    /** The Keystore's certificate chain for the device key. Needs no Google Play. */
    data object KeyAttestation : Attestation
}

/**
 * @param baseUrl where the server mounts the exchange routes, e.g. `https://api.example.com/app-check`.
 * @param debugToken for debug builds on emulators and CI only; takes precedence over attestation.
 * @param attestation the attestation flow; Play Integrity with classic requests by default.
 * @param strongBox keep the device key in StrongBox (Android 9+), as a server with `requireStrongBox`
 * demands. Key generation then throws `StrongBoxUnavailableException` on devices without one.
 */
class AppCheckClient(
    context: Context,
    baseUrl: String,
    private val debugToken: String? = null,
    private val attestation: Attestation = Attestation.PlayIntegrity(ClassicPlayIntegrity(context)),
    private val strongBox: Boolean = false,
) {
    private val baseUrl = baseUrl.trimEnd('/')
    private val preferences = context.applicationContext.getSharedPreferences("app_check", Context.MODE_PRIVATE)
    /** Sent with each attestation: a server that decodes through Google and serves several packages needs it. */
    private val packageName: String = context.applicationContext.packageName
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
     * The headers to send with one API request: the token, plus a signature by the device key
     * over the host, method, path, time, a nonce, the body and the `Authorization` header when the
     * server requires proofs.
     *
     * @param host the host the request goes to, with the port unless it is 80 or 443, e.g.
     * `api.example.com` (a port of 80 or 443 is dropped from what is signed anyway).
     * @param pathAndQuery exactly what goes on the wire, percent-encoded, e.g. `/api/orders?page=2`.
     * @param authorization the `Authorization` header the request is sent with, if any.
     */
    fun headers(
        host: String,
        method: String,
        pathAndQuery: String,
        body: ByteArray? = null,
        authorization: String? = null,
    ): Map<String, String> {
        val digest = base64(MessageDigest.getInstance("SHA-256").digest(body ?: ByteArray(0)))
        val credentials = authorizationDigest(authorization)
        var keyReplaced = false
        while (true) {
            currentToken()
            var orphaned: String? = null
            val headers = lock.read {
                // Read again under the lock: another thread may have invalidated or replaced it.
                val current = token?.takeIf { serverNow() < refreshAt } ?: return@read null
                // Debug tokens are not bound to a device key.
                if (debugToken != null) return@read mapOf(TOKEN_HEADER to current)
                val privateKey = devicePrivateKey()
                if (privateKey == null) {
                    orphaned = current
                    return@read null
                }
                val timestamp = serverNow()
                val nonce = base64Url(ByteArray(16).also(random::nextBytes))
                val message = proofMessage(host, method, pathAndQuery, timestamp, nonce, digest, credentials)
                val signature = base64(sign(privateKey, message.toByteArray(Charsets.UTF_8)))
                mapOf(TOKEN_HEADER to current, PROOF_HEADER to "$timestamp.$nonce.$digest.$signature")
            }
            if (headers != null) return headers
            // The device key is gone (cleared credentials, a restored backup), and no request can be
            // signed for the token bound to it: drop that token, so the next round attests a new key.
            // Done outside the read lock, which cannot be upgraded, and once per call at most.
            val stale = orphaned ?: continue
            if (keyReplaced) throw GeneralSecurityException("the device key is not in the Keystore")
            keyReplaced = true
            lock.write { if (token == stale) token = null }
        }
    }

    /** Refreshes the token with the registered device key, or attests a new key when there is none or the server no longer accepts it. */
    private fun exchangeWithDeviceKey(): JSONObject {
        val keyId = preferences.getString(PREF_KEY_ID, null)
        val privateKey = devicePrivateKey()
        if (keyId != null && privateKey != null) {
            try {
                return assertKey(keyId, privateKey)
            } catch (error: AppCheckServerException) {
                // The server forgot the key, or it is due for its periodic re-attestation.
                if (error.code != "unknown_key" && error.code != "reattestation_required") throw error
            } catch (error: GeneralSecurityException) {
                // The key is no longer usable on this device: replace it.
            }
        }
        return attest()
    }

    /** Exchanges a signature of a fresh challenge by the registered device key for a token. */
    private fun assertKey(keyId: String, privateKey: PrivateKey): JSONObject {
        val challenge = challenge()
        val signature = base64(sign(privateKey, challenge.toByteArray()))
        return post("android/assert", JSONObject().put("keyId", keyId).put("challenge", challenge).put("signature", signature))
    }

    /** Registers a new device key, through whichever flow this client was built for. */
    private fun attest(): JSONObject = when (attestation) {
        is Attestation.PlayIntegrity -> attestWithPlayIntegrity(attestation.provider, attestation.attestKey)
        Attestation.KeyAttestation -> attestWithKeyAttestation()
    }

    /**
     * Sends an attestation of the new device key [publicKey] (its SubjectPublicKeyInfo) and keeps the
     * `keyId` the server registers it under. A lost answer costs a resend, not another key and another
     * Play Integrity request: transient failures (network errors, HTTP 429 and 5xx) are retried with
     * the same body, and the keyId the server derives from the key (base64url SHA-256 of
     * [publicKey]) is stored before sending, so the next refresh tries that key first.
     */
    private fun submitAttestation(route: String, body: JSONObject, publicKey: ByteArray): JSONObject {
        val keyId = base64Url(MessageDigest.getInstance("SHA-256").digest(publicKey))
        preferences.edit().putString(PREF_KEY_ID, keyId).apply()
        val exchange = try {
            withRetries { post(route, body) }
        } catch (error: AppCheckServerException) {
            if (error.code != "invalid_challenge") {
                preferences.edit().remove(PREF_KEY_ID).apply()
                throw error
            }
            // With `oneTimeChallenges`, a resend after a lost answer finds its challenge used: the server
            // most likely registered the key the first time, so refresh with it. If it did not, or derives
            // another keyId, it answers `unknown_key` and the next refresh attests a new key.
            val privateKey = devicePrivateKey() ?: throw GeneralSecurityException("the new device key is not in the Keystore")
            return assertKey(keyId, privateKey)
        }
        preferences.edit().putString(PREF_KEY_ID, exchange.getString("keyId")).apply()
        return exchange
    }

    /**
     * Runs [operation] again after transient failures (network errors, HTTP 429 and 5xx), waiting 1 s,
     * then 2 s. Any other answer, such as a rejected attestation, is final.
     */
    private fun <T> withRetries(attempts: Int = 3, operation: () -> T): T {
        var attempt = 1
        while (true) {
            try {
                return operation()
            } catch (error: IOException) {
                if (attempt >= attempts) throw error
            } catch (error: AppCheckServerException) {
                if (attempt >= attempts || (error.status != 429 && error.status < 500)) throw error
            }
            Thread.sleep(attempt * 1_000L)
            attempt++
        }
    }

    /**
     * Play Integrity: a new Keystore key, and a Play Integrity verdict bound to it and to the
     * server's challenge. Play errors (no Play Store, network, quota) propagate from
     * the provider: retry later with backoff. With [attestKey], key generation can throw
     * as described at [attestWithKeyAttestation].
     */
    private fun attestWithPlayIntegrity(provider: IntegrityTokenProvider, attestKey: Boolean): JSONObject {
        val challenge = challenge()
        val publicKey = generateDeviceKey(attestationChallenge = if (attestKey) challenge.toByteArray() else null).encoded
        val integrityToken = provider.requestToken(playIntegrityRequestHash(challenge, publicKey))
        val privateKey = devicePrivateKey() ?: throw GeneralSecurityException("the new device key is not in the Keystore")
        val body = JSONObject()
            .put("challenge", challenge)
            .put("integrityToken", integrityToken)
            .put("publicKey", base64(publicKey))
            .put("signature", base64(sign(privateKey, challenge.toByteArray())))
            .put("packageName", packageName)
        if (attestKey) body.put("certificateChain", certificateChain())
        return submitAttestation("android/play-integrity", body, publicKey)
    }

    /**
     * Key attestation: a new hardware key whose certificate chain carries the server's challenge,
     * and the challenge signed with it to show the app holds the key.
     * `generateKeyPair` throws `java.security.ProviderException` on devices that cannot
     * attest, and when a device has temporarily run out of remotely provisioned
     * attestation keys (it fetches more when online): let it propagate and retry later.
     */
    private fun attestWithKeyAttestation(): JSONObject {
        val challenge = challenge()
        val publicKey = generateDeviceKey(attestationChallenge = challenge.toByteArray()).encoded
        val privateKey = devicePrivateKey() ?: throw GeneralSecurityException("the new device key is not in the Keystore")
        val body = JSONObject()
            .put("challenge", challenge)
            .put("certificateChain", certificateChain())
            .put("signature", base64(sign(privateKey, challenge.toByteArray())))
            .put("packageName", packageName)
        return submitAttestation("android/key-attestation", body, publicKey)
    }

    /** The device key's certificate chain, leaf first, each base64 DER. */
    private fun certificateChain(): JSONArray {
        val chain = keyStore.getCertificateChain(KEY_ALIAS)
            ?: throw GeneralSecurityException("the device produced no attestation certificate chain")
        return JSONArray().also { certificates -> chain.forEach { certificates.put(base64(it.encoded)) } }
    }

    /** Replaces the device key. Its certificate chain carries [attestationChallenge] when one is given. */
    private fun generateDeviceKey(attestationChallenge: ByteArray?): PublicKey {
        preferences.edit().remove(PREF_KEY_ID).apply()
        keyStore.deleteEntry(KEY_ALIAS)
        val spec = KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
        if (attestationChallenge != null) spec.setAttestationChallenge(attestationChallenge)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) spec.setIsStrongBoxBacked(true)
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

    /** A fresh challenge from the server. */
    private fun challenge(): String = post("challenge", JSONObject()).getString("challenge")

    /** `null` when there is no key yet, or the stored one did not survive (restored backup, cleared credentials). */
    private fun devicePrivateKey(): PrivateKey? = try {
        keyStore.getKey(KEY_ALIAS, null) as? PrivateKey
    } catch (error: GeneralSecurityException) {
        null
    }

    /** A SHA256withECDSA signature of [message], in the DER form `Signature` produces and the server accepts. */
    private fun sign(privateKey: PrivateKey, message: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").run {
            initSign(privateKey)
            update(message)
            sign()
        }

    /** Unix seconds on the server's clock. */
    private fun serverNow(): Long = System.currentTimeMillis() / 1000 + clockOffset

    private fun base64(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.NO_WRAP)

    private fun base64Url(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)

    /** POSTs [body] as JSON to an exchange route. A non-200 answer throws [AppCheckServerException] with the server's error code. */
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

    companion object {
        /**
         * What a request proof signs, as the server's `createProofMessage` builds it. Test vector:
         * host `API.Example.com:443`, method `post`, path `/api/orders?page=2`, timestamp 1700000000,
         * nonce `AAECAwQFBgcICQoLDA0ODw`, body `{"item":42}` (digest
         * `vHlB39UT0/KDXUZX5Su9O9WV3NTPa+Ezu9WqOwubvZg=`), Authorization `Bearer user-token-1` (digest
         * `5Bfc8FqOuHyHa9m9aSa3A5PjwXvkbBwlirdlZ-OEg-k`) give a message whose SHA-256 is
         * `db9b4ed9fd398834f357e5e09b557ef63ea0ac266016860593babc2a7de7abad`.
         */
        fun proofMessage(
            host: String,
            method: String,
            pathAndQuery: String,
            timestamp: Long,
            nonce: String,
            bodyDigest: String,
            authorizationDigest: String,
        ): String =
            listOf(
                "app-check-proof:v1", canonicalHost(host), method.uppercase(), pathAndQuery, timestamp.toString(), nonce, bodyDigest,
                authorizationDigest,
            ).joinToString("\n")

        /**
         * The line a proof signs for the `Authorization` header, as the server's `proofAuthorizationDigest`
         * computes it: base64url (unpadded) SHA-256 of the UTF-8 value without surrounding spaces and tabs;
         * of zero bytes without the header, which gives `47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU`.
         */
        fun authorizationDigest(authorization: String?): String {
            val value = (authorization ?: "").trim(' ', '\t')
            val digest = MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
            return Base64.encodeToString(digest, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        }

        /** Lower case, no trailing dot, no port when it is 80 or 443: the form the server compares. */
        fun canonicalHost(host: String): String {
            var name = host.lowercase()
            var port = ""
            val colon = name.lastIndexOf(':')
            if (colon >= 0 && ']' !in name.substring(colon)) {
                port = name.substring(colon + 1)
                name = name.substring(0, colon)
            }
            name = name.removeSuffix(".")
            return if (port.isEmpty() || port == "80" || port == "443") name else "$name:$port"
        }

        private val random = SecureRandom()
        /** The Android Keystore provider, backed by the device's secure hardware where it has some. */
        private const val KEYSTORE = "AndroidKeyStore"
        /** Alias of the device key in the Keystore. */
        private const val KEY_ALIAS = "app_check_device_key"
        /** Preference holding the `keyId` the server returned for the device key. */
        private const val PREF_KEY_ID = "keyId"
        private const val TOKEN_HEADER = "X-App-Check"
        private const val PROOF_HEADER = "X-App-Check-Proof"
        /** Connect and read timeout of each exchange request. */
        private const val TIMEOUT_MILLIS = 15_000

        /** Refresh this long before the token expires (or halfway through a shorter-lived token). */
        private const val REFRESH_MARGIN_SECONDS = 300L
    }
}

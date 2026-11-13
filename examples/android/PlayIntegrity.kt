// Play Integrity token providers for AppCheckClient's default attestation flow.
//
// Copy next to AppCheckClient.kt (same package). Needs the Play Integrity library,
//
//   implementation("com.google.android.play:integrity:1.4.0") // or later
//
// the Play Integrity API turned on in Play Console (App integrity) and a Google Cloud
// project linked there. Each attestation costs one request from the app's daily quota;
// token refreshes in between are signatures by the device key and cost nothing.
//
// Classic requests (the client's default) can be decoded by the server itself, with the
// response encryption keys from Play Console (server: `playIntegrity.responseKeys`):
//
//   val appCheck = AppCheckClient(context, baseUrl) // = Attestation.PlayIntegrity(ClassicPlayIntegrity(context))
//
// Standard requests answer faster once warmed up, but only Google can decode them
// (server: `playIntegrity.googleApi`):
//
//   val integrity = StandardPlayIntegrity(context, cloudProjectNumber = 123456789012L)
//   integrity.warmUp() // optional, from a background thread at app start
//   val appCheck = AppCheckClient(context, baseUrl, attestation = Attestation.PlayIntegrity(integrity))

package com.example.appcheck

import android.content.Context
import com.google.android.gms.tasks.Task
import com.google.android.gms.tasks.Tasks
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.IntegrityTokenRequest
import com.google.android.play.core.integrity.StandardIntegrityException
import com.google.android.play.core.integrity.StandardIntegrityManager.PrepareIntegrityTokenRequest
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenProvider
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenRequest
import com.google.android.play.core.integrity.model.StandardIntegrityErrorCode
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit

/**
 * Classic Play Integrity requests: the request hash goes in as the nonce.
 *
 * @param cloudProjectNumber needed only when the app is not distributed exclusively through Google Play.
 */
class ClassicPlayIntegrity(context: Context, private val cloudProjectNumber: Long? = null) : IntegrityTokenProvider {
    private val manager = IntegrityManagerFactory.create(context.applicationContext)

    override fun requestToken(requestHash: String): String {
        val request = IntegrityTokenRequest.builder().setNonce(requestHash)
        cloudProjectNumber?.let { request.setCloudProjectNumber(it) }
        return await(manager.requestIntegrityToken(request.build())).token()
    }
}

/** Standard Play Integrity requests, with the token provider prepared once and reused. */
class StandardPlayIntegrity(context: Context, private val cloudProjectNumber: Long) : IntegrityTokenProvider {
    private val manager = IntegrityManagerFactory.createStandard(context.applicationContext)

    @Volatile
    private var provider: StandardIntegrityTokenProvider? = null

    /** Prepares the token provider ahead of the first attestation. Blocking. */
    fun warmUp() {
        prepared(renew = false)
    }

    override fun requestToken(requestHash: String): String =
        try {
            request(prepared(renew = false), requestHash)
        } catch (error: StandardIntegrityException) {
            // A provider lives a limited time (or Play was updated): prepare a new one, once.
            if (error.errorCode != StandardIntegrityErrorCode.INTEGRITY_TOKEN_PROVIDER_INVALID) throw error
            request(prepared(renew = true), requestHash)
        }

    @Synchronized
    private fun prepared(renew: Boolean): StandardIntegrityTokenProvider {
        if (!renew) provider?.let { return it }
        val request = PrepareIntegrityTokenRequest.builder().setCloudProjectNumber(cloudProjectNumber).build()
        return await(manager.prepareIntegrityToken(request)).also { provider = it }
    }

    private fun request(provider: StandardIntegrityTokenProvider, requestHash: String): String =
        await(provider.request(StandardIntegrityTokenRequest.builder().setRequestHash(requestHash).build())).token()
}

/** Blocks on a Play task and rethrows the exception it failed with (`IntegrityServiceException`, ...). */
private fun <T> await(task: Task<T>): T =
    try {
        Tasks.await(task, TIMEOUT_SECONDS, TimeUnit.SECONDS)
    } catch (error: ExecutionException) {
        throw error.cause ?: error
    }

private const val TIMEOUT_SECONDS = 30L

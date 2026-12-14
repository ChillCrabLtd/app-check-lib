---
title: App de Android
description: Elige entre Google Play Integrity y la atestación de claves de Android, configura tu servidor e integra el cliente de referencia en Kotlin.
---

Android se atesta mediante **uno** de dos métodos, elegido en el servidor. El cliente de referencia, [`AppCheckClient.kt`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/android/AppCheckClient.kt) junto con [`PlayIntegrity.kt`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/android/PlayIntegrity.kt), admite ambos (minSdk 24).

## 1. Elegir un flujo

```mermaid
flowchart TD
    Q1{¿La app se instala solo<br/>desde Google Play?}
    Q1 -- sí --> Q2{¿Quieres el veredicto de Google<br/>sobre el binario y el dispositivo?}
    Q1 -- "no (otras tiendas, sideloading,<br/>dispositivos sin Google Play)" --> KA[Atestación de claves<br/>android.keyAttestation]
    Q2 -- sí --> PI[Play Integrity + hardwareKey<br/>android.playIntegrity]
    Q2 -- "no, basta la prueba de hardware" --> KA
```

| | Play Integrity (`playIntegrity`) | Atestación de claves (`keyAttestation`) |
| --- | --- | --- |
| Necesita Google Play en el dispositivo | Sí | No |
| Verifica el binario exacto de Play | Sí (`PLAY_RECOGNIZED`) | No: paquete y certificado de firma |
| Veredicto del dispositivo | El de Google (`MEETS_DEVICE_INTEGRITY`…) | El del hardware (bootloader bloqueado, arranque verificado) |
| Llamadas por atestación | Google Play, más la API de Google con `googleApi` | Ninguna |
| Cuota | Cuota diaria de Play Integrity | Ninguna |

El servidor acepta exactamente uno de ellos. Si cambias más adelante, los dispositivos registrados mediante el otro flujo volverán a atestarse automáticamente.

## 2. El certificado de firma de la app

Ambos flujos comprueban que la app esté firmada con **tu** clave. Obtén el SHA-256 de la **clave de firma de la app**: con Play App Signing, se trata de la clave de Google, no de tu clave de carga.

- Play Console → Probar y publicar → Integridad de la app → **Firma de la app** → Certificado de la clave de firma de la app → SHA-256.
- Para compilaciones de depuración, el keystore de depuración:

```bash
keytool -list -v -keystore ~/.android/debug.keystore -alias androiddebugkey -storepass android
```

```ts
certificateSha256Digests: ['AB:CD:EF:…'], // hexadecimal con o sin dos puntos, o base64
```

## 3a. Play Integrity

### Play Console

1. Play Console → Integridad de la app → **API de Play Integrity**: actívala y vincula un proyecto de Google Cloud.
2. Elige cómo decodifica los tokens el servidor:

| | `responseKeys` (recomendado para empezar) | `googleApi` |
| --- | --- | --- |
| Decodificado por | Tu servidor, localmente | `decodeIntegrityToken` de Google |
| Tipos de solicitud | Clásicas (el valor por defecto del cliente) | Clásicas y estándar |
| Configuración | Play Console → Integridad de la app → API de Play Integrity → Cifrado de respuestas → descarga las claves de **descifrado** y **verificación** | Una cuenta de servicio en el proyecto de Cloud vinculado |
| Costo | Ninguno por decodificación | Cada decodificación cuenta contra una cuota: configura `maxDecodesPerMinute` |

### Servidor

```ts
android: {
  packageName: 'com.example.app',
  certificateSha256Digests: ['AB:CD:…'],
  playIntegrity: {
    responseKeys: { decryptionKey: '…', verificationKey: '…' },
    // o: googleApi: { serviceAccount: process.env.GOOGLE_SERVICE_ACCOUNT_JSON! },
    hardwareKey: {}, // recomendado: la clave del dispositivo debe residir en hardware seguro
  },
},
```

| Opción | Valor predeterminado | Notas |
| --- | --- | --- |
| `appRecognition` | `['PLAY_RECOGNIZED']` | Añade `'UNRECOGNIZED_VERSION'` para compilaciones de prueba instaladas externamente (servidores de desarrollo) |
| `deviceIntegrity` | `['MEETS_DEVICE_INTEGRITY']` | `['MEETS_STRONG_INTEGRITY']` es más estricto; `MEETS_BASIC_INTEGRITY` admite dispositivos rooteados |
| `requireLicensed` | `false` | Exige instalación desde Play |
| `playProtect` | sin definir | P. ej. `['NO_ISSUES', 'NO_DATA']`; requiere tener activada la respuesta de Play Protect |
| `hardwareKey` | sin definir | `{}` para exigir la cadena de certificados de hardware de la clave (cliente: `attestKey = true`) |
| `reattestAfterSeconds` | 30 días | Cuánto tiempo renueva tokens una clave antes de pedir un nuevo veredicto; cada veredicto consume cuota |
| `checkVerdict` | sin definir | Política adicional, p. ej. sobre `appAccessRiskVerdict` |

:::tip[Por qué usar hardwareKey]
Play Integrity demuestra la identidad de la app y del dispositivo en el momento del veredicto, pero no dice nada sobre dónde guarda la app su clave. Con `hardwareKey`, la app también envía la cadena de certificados de la clave emitida por el hardware seguro, lo que demuestra que la clave no puede copiarse fuera del dispositivo y que el dispositivo reporta la misma app y un bootloader bloqueado.
:::

### Cliente

Añade la dependencia, copia ambos archivos Kotlin en tu app (cambia el paquete) y crea el cliente:

```kotlin
// build.gradle.kts
implementation("com.google.android.play:integrity:1.4.0") // o posterior
```

```kotlin
// Play Integrity, solicitudes clásicas, con cadena de certificados de hardware (servidor: hardwareKey)
val appCheck = AppCheckClient(
    context,
    "https://api.example.com/app-check",
    attestation = Attestation.PlayIntegrity(ClassicPlayIntegrity(context), attestKey = true),
)

// Solicitudes estándar (servidor: googleApi)
val integrity = StandardPlayIntegrity(context, cloudProjectNumber = 123456789012L)
val appCheck = AppCheckClient(context, baseUrl, attestation = Attestation.PlayIntegrity(integrity, attestKey = true))
```

## 3b. Atestación de claves

### Servidor

```ts
android: {
  packageName: 'com.example.app',
  certificateSha256Digests: ['AB:CD:…'],
  keyAttestation: {}, // por defecto: TEE o StrongBox, bootloader bloqueado y arranque verificado, lista de revocación activa
},
```

| Opción | Valor predeterminado | Notas |
| --- | --- | --- |
| `bootStates` | `['verified']` | Añade `'self-signed'` junto con `selfSignedBootKeys` para aceptar un SO personalizado como GrapheneOS |
| `requireStrongBox` | `false` | Solo claves en un elemento seguro StrongBox (cliente: `strongBox = true`) |
| `requireRemoteProvisioning` | `false` | Solo claves de atestación RKP; cierra la brecha de keyboxes filtrados, pero rechaza dispositivos antiguos |
| `minPatchLevel` | sin definir | Parche de seguridad más antiguo aceptado, formato `YYYYMM` |
| `reattestAfterSeconds` | 30 días | Frecuencia con la que se vuelve a comprobar el estado de arranque del dispositivo |
| `revocationList` | Lista de Google | Se descarga aproximadamente una vez al día y se guarda en caché en el almacén; `false` la desactiva (no recomendado) |
| `checkAttestation` | sin definir | Política adicional; su contexto indica si el dispositivo usa claves de fábrica o RKP |

Para decidir si activar `requireRemoteProvisioning`, mide primero: registra `context.provisioning` dentro de `checkAttestation` (devolviendo `true`) durante un tiempo y comprueba cuántos de tus usuarios siguen usando claves de fábrica.

### Cliente

```kotlin
val appCheck = AppCheckClient(context, "https://api.example.com/app-check", attestation = Attestation.KeyAttestation)
```

No se necesita ninguna dependencia de Play Integrity para este flujo (puedes omitir `PlayIntegrity.kt`).

## 4. Firmar solicitudes a la API

Cada método del cliente realiza operaciones bloqueantes de red, Keystore o Play: llámalo desde un hilo o dispatcher en segundo plano, nunca desde el hilo principal. Con OkHttp, un **interceptor de red** firma cada intento, incluidos los reintentos y redirecciones propios de OkHttp:

```kotlin
val client = OkHttpClient.Builder().addNetworkInterceptor { chain ->
    val request = chain.request()
    val body = request.body?.let { Buffer().also(it::writeTo).readByteArray() }
    val url = request.url
    val query = url.encodedQuery?.takeIf { it.isNotEmpty() }
    val pathAndQuery = url.encodedPath + (query?.let { "?$it" } ?: "")
    val host = (if (':' in url.host) "[${url.host}]" else url.host) + ":${url.port}"
    val signed = request.newBuilder()
    if (body != null) signed.method(request.method, body.toRequestBody(request.body?.contentType()))
    appCheck.headers(host, request.method, pathAndQuery, body, request.header("Authorization"))
        .forEach { (name, value) -> signed.header(name, value) }
    chain.proceed(signed.build())
}.build()
```

Establece `Authorization` en un interceptor de aplicación o en un `Authenticator`, de modo que ya esté presente cuando firme el interceptor de red.

Ante un 401 cuyo código de error empiece por `token_`, o sea `proof_invalid`, llama a `appCheck.invalidateToken()` y reintenta una vez.

## Qué hace el cliente por ti

- Genera una clave P-256 en Android Keystore (StrongBox si se solicita), vinculada al desafío cuando el flujo requiere cadena de certificados.
- Solicita el veredicto de Play Integrity sobre `hash(challenge + public key)`, de modo que el veredicto quede vinculado a esta clave.
- Guarda el `keyId` que devuelve el servidor, renueva tokens mediante `android/assert` (una firma, sin consumir cuota) y vuelve a atestarse ante `unknown_key` o `reattestation_required`.
- Reintenta fallos transitorios (red, 429, 5xx) con una breve espera exponencial.

## Emuladores

Los emuladores no pueden pasar ninguno de los dos flujos. Proporciona a las compilaciones de depuración un [token de depuración](/app-check-lib/es/guide/testing/#tokens-de-depuración):

```kotlin
val debugToken = if (BuildConfig.DEBUG) BuildConfig.APP_CHECK_DEBUG_TOKEN.ifEmpty { null } else null
val appCheck = AppCheckClient(context, "https://dev.example.com/app-check", debugToken)
```

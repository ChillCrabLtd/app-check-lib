---
title: Protocolo HTTP
description: Formato de red para las rutas de intercambio, respuestas de token y firmas de prueba de solicitud al implementar un cliente en otro lenguaje o framework.
---

Lo que envían los clientes de referencia, pensado para escribir un cliente en otro lenguaje o framework (Flutter, React Native, Kotlin Multiplatform…). El trabajo del lado del dispositivo —generar claves y comunicarse con App Attest o Play Integrity— debe hacerse de forma nativa. Todo lo demás es HTTPS plano y JSON.

Los clientes de referencia son la versión ejecutable de esta página: [Swift](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/ios/AppCheckClient.swift), [Kotlin](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/android/AppCheckClient.kt).

## Convenciones

- Toda ruta de intercambio es `POST <base>/<route>` con un objeto JSON en el cuerpo, donde `<base>` es donde tu backend las monta (p. ej. `https://api.example.com/app-check`).
- Los valores binarios van en **base64** (estándar o seguro para URL, relleno opcional).
- Un resultado exitoso devuelve `200` con cuerpo JSON. Un fallo devuelve 4xx o 5xx con `{ "error": { "code": "…", "message": "…" } }`: consulta los [códigos de error](/app-check-lib/es/reference/errors/).
- Un desafío es **opaco**: usa la cadena exactamente tal como se recibe. Cuando se indica que algo se «firma sobre el desafío», se refiere a sus bytes en UTF-8.

## Respuestas de token

Toda ruta que emite un token responde:

```json
{ "token": "eyJ…", "expiresIn": 3600, "expiresAt": 1765432100, "keyId": "…" }
```

| Campo | Significado |
| --- | --- |
| `token` | Envíalo en la cabecera `X-App-Check` en las solicitudes a la API |
| `expiresIn` | Segundos hasta que caduque. Renuévalo unos minutos antes |
| `expiresAt` | Segundos Unix. **Reloj del servidor = `expiresAt - expiresIn`**: úsalo para las marcas de tiempo de las pruebas |
| `keyId` | Solo en atestaciones de Android: el identificador de la clave del dispositivo para llamadas posteriores a `android/assert` |

## `challenge`

Solicitud: `{}`. Respuesta: `{ "challenge": "…", "expiresIn": 300 }`. Solicita uno nuevo antes de cada atestación o renovación; cada desafío se acepta una sola vez.

## iOS

### `ios/attest`

```json
{ "keyId": "<de generateKey>", "challenge": "<challenge>", "attestation": "<base64>" }
```

`attestation` es el resultado de `DCAppAttestService.attestKey(keyId, clientDataHash: SHA256(challenge))`.

### `ios/assert`

```json
{ "keyId": "<keyId atestado>", "challenge": "<nuevo challenge>", "assertion": "<base64>" }
```

`assertion` es `generateAssertion(keyId, clientDataHash: SHA256(challenge))`. Ante `unknown_key` o `reattestation_required`, genera y atesta una clave nueva.

## Android

### `android/play-integrity`

```json
{
  "challenge": "<challenge>",
  "integrityToken": "<token de Play Integrity>",
  "publicKey": "<SubjectPublicKeyInfo en base64 de la clave P-256 del dispositivo>",
  "signature": "<firma ECDSA-SHA256 en base64 del challenge hecha con la clave del dispositivo>",
  "certificateChain": ["<DER en base64, certificado hoja primero>", "…"],
  "packageName": "com.example.app"
}
```

- Solicita el token de integridad con el nonce (clásico) o request hash (estándar) igual a
  `base64url(SHA-256("app-check:play-integrity:v1\n" + challenge + "\n" ‖ publicKey))`, sin relleno, donde `publicKey` son los bytes de SubjectPublicKeyInfo. La biblioteca lo exporta como `playIntegrityRequestHash(challenge, publicKey)`.
- `certificateChain` es obligatorio con `hardwareKey`: crea la clave con `setAttestationChallenge(challenge en UTF-8)` y envía `KeyStore.getCertificateChain(alias)`.
- `packageName` es opcional; es necesario con `googleApi` cuando el servidor atiende varios paquetes.
- Las firmas pueden ir en DER (como las genera `java.security.Signature`) o en formato sin procesar `r ‖ s` (64 bytes).

### `android/key-attestation`

```json
{
  "challenge": "<challenge>",
  "certificateChain": ["<DER en base64, certificado hoja primero>", "…"],
  "signature": "<firma ECDSA-SHA256 en base64 del challenge hecha con la clave del dispositivo>",
  "packageName": "com.example.app"
}
```

La clave debe ser una clave EC P-256 generada en Keystore con `setAttestationChallenge(challenge en UTF-8)`.

### `android/assert`

```json
{ "keyId": "<keyId de la respuesta de atestación>", "challenge": "<nuevo challenge>", "signature": "<base64>" }
```

## `debug`

```json
{ "debugToken": "<uno de los debugTokens del servidor>", "platform": "ios" }
```

Responde `404` cuando el servidor no tiene tokens de depuración configurados.

## Solicitudes a la API

Cada solicitud protegida lleva dos cabeceras:

| Cabecera | Valor |
| --- | --- |
| `X-App-Check` | El token |
| `X-App-Check-Proof` | `<timestamp>.<nonce>.<bodyDigest>.<signature>` (no es necesaria con un token de depuración) |

| Parte | Valor |
| --- | --- |
| `timestamp` | Segundos Unix **según el reloj del servidor** (dentro de un margen de 60 s) |
| `nonce` | 16 bytes aleatorios, en base64url sin relleno (se aceptan de 16 a 64 caracteres) |
| `bodyDigest` | SHA-256 en base64 o base64url de los bytes exactos del cuerpo (de cero bytes si no hay cuerpo), tal como se firmó |
| `signature` | Consulta abajo |

El mensaje firmado son estas líneas unidas por `\n`, sin salto de línea final:

```text
app-check-proof:v1
<host>
<METHOD>
<path and query>
<timestamp>
<nonce>
<bodyDigest>
<authorizationDigest>
```

| Línea | Regla |
| --- | --- |
| `host` | En minúsculas, sin punto final, omitiendo el puerto cuando es 80 o 443; IPv6 entre corchetes |
| `METHOD` | En mayúsculas |
| `path and query` | Exactamente como se envía, p. ej. `/api/orders?page=2`; sin `?` cuando la query está vacía |
| `authorizationDigest` | SHA-256 en base64url (sin relleno) de la cabecera `Authorization` sin espacios ni tabulaciones al inicio o al final; de la cadena vacía cuando no está presente |

**Firma:**

- **iOS:** `base64(generateAssertion(keyId, clientDataHash: SHA256(message)))`.
- **Android:** `base64(ECDSA-SHA256(message en UTF-8))` con la clave del dispositivo (DER o `r ‖ s` sin procesar).

La biblioteca exporta `createProofMessage` y `proofAuthorizationDigest`, y el vector de prueba en [`test/proof.test.ts`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/test/proof.test.ts) (repetido en los comentarios de los clientes) te permite comprobar tu implementación byte por byte.

## Lista de comportamiento del cliente

- Mantén juntos un token y la clave a la que está vinculado; nunca firmes con una clave a la que el token no esté vinculado.
- Renueva unos minutos antes de `expiresAt`; comparte una única renovación entre solicitudes concurrentes.
- Ante `401` con `token_*` o `proof_invalid`: descarta el token, obtén uno nuevo, vuelve a firmar la solicitud y reintenta **una vez**.
- Ante `unknown_key` o `reattestation_required`: descarta la clave, genera y atesta una nueva.
- Ante `invalid_challenge`: solicita un desafío nuevo.
- Ante `429`, `503` (`provider_unavailable`) o errores de red: espera antes de reintentar respetando `Retry-After`.
- Firma cada intento de nuevo (incluidos reintentos y redirecciones): con `oneTimeProofs`, una prueba reenviada es rechazada.

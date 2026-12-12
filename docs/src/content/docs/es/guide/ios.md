---
title: App de iOS
description: Activa Apple App Attest e integra el cliente de referencia en Swift en tu app de iOS.
---

En iOS, la biblioteca utiliza **App Attest**. El repositorio incluye un cliente de referencia, [`AppCheckClient.swift`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/ios/AppCheckClient.swift): un solo archivo, iOS 15+, sin dependencias fuera del SDK. Cópialo directamente en tu app.

## 1. Activar App Attest

1. En el portal de Apple Developer, abre tu App ID y activa la capacidad **App Attest**.
2. En Xcode, añade la capacidad **App Attest** al target de la app. Xcode agregará el entitlement `com.apple.developer.devicecheck.appattest-environment`.
3. Anota tu **Team ID** (el prefijo del App ID, de 10 caracteres) y el **bundle ID**.

## 2. Configurar el servidor

```ts
ios: {
  teamId: 'ABCDE12345',
  bundleId: 'com.example.app', // o una lista, p. ej. la app y sus extensiones
}
```

| Opción | Valor predeterminado | Cuándo cambiarla |
| --- | --- | --- |
| `allowDevelopment` | `false` | `true` en servidores de desarrollo, para compilaciones ejecutadas desde Xcode (entorno de desarrollo de App Attest) |
| `keyTtlSeconds` | 90 días | Una clave sin uso durante este tiempo se olvida; la app entonces atesta una nueva |
| `reattestAfterSeconds` | sin definir | Fuerza una atestación nueva periódicamente (p. ej. 180 días) |
| `allowedValidationCategories` | sin definir | Acepta solo compilaciones de App Store (4), TestFlight (2), desarrollo (3) o ad hoc/enterprise (5) |
| `checkAttestation` | sin definir | Política adicional sobre claves nuevas, como la métrica de fraude de Apple del recibo |

## 3. Usar el cliente

```swift
let appCheck = AppCheckClient(baseURL: URL(string: "https://api.example.com/app-check")!)

var request = URLRequest(url: URL(string: "https://api.example.com/api/orders?page=2")!)
request.httpMethod = "POST"
request.httpBody = try JSONEncoder().encode(order)
request.setValue("Bearer \(sessionToken)", forHTTPHeaderField: "Authorization") // establecer antes de firmar
request = try await appCheck.authorized(request) // añade X-App-Check y X-App-Check-Proof
let (data, response) = try await URLSession.shared.data(for: request)
```

`authorized(_:)` obtiene un token cuando hace falta (atestando la primera vez y renovando con una aserción después) y firma esta solicitud exacta. Establece el cuerpo y la cabecera `Authorization` **antes** de llamarlo: ambos se firman.

### Gestionar un 401

```swift
// errorCode(from:) es tu función: decodifica { "error": { "code": "…" } } del cuerpo.
if let http = response as? HTTPURLResponse, http.statusCode == 401,
   let code = errorCode(from: data), code.hasPrefix("token_") || code == "proof_invalid" {
    await appCheck.invalidateToken()
    // autorizar de nuevo (una prueba nueva en cada intento) y reintentar una vez
}
```

`proof_invalid` puede ocurrir si el reloj del dispositivo saltó desde la última renovación: un token nuevo lo vuelve a sincronizar. Reintenta **una vez**; un segundo fallo es un rechazo real.

## Qué hace el cliente por ti

```mermaid
flowchart TD
    A[authorized request] --> B{¿Token aún vigente?}
    B -- sí --> S[Firmar la solicitud con la clave]
    B -- no --> C{¿Clave registrada?}
    C -- sí --> D[ios/assert: firmar un desafío]
    C -- no --> E[generateKey + attestKey con Apple]
    E --> F[ios/attest]
    D -- unknown_key / reattestation_required --> E
    D --> S
    F --> S
```

- **Concurrencia:** las solicitudes concurrentes comparten una sola renovación; una solicitud nunca se firma con una clave a la que su token no esté vinculado.
- **Respuestas perdidas:** una clave solo puede atestarse una vez. Si se pierde la respuesta de `ios/attest`, el cliente reintenta con la misma atestación y, si hace falta, pasa a renovar usando la clave.
- **Apple no disponible:** ante `DCError.serverUnavailable`, conserva la clave y reintenta más tarde, en lugar de crear una clave nueva (lo cual costaría otra llamada a Apple).
- **Reloj:** las marcas de tiempo de las pruebas usan el reloj del servidor, calculado a partir de `expiresAt - expiresIn` en cada respuesta de token.

## Simulador y CI

El simulador no puede usar App Attest. Proporciona a las compilaciones de depuración un [token de depuración](/app-check-lib/es/guide/testing/#tokens-de-depuración):

```swift
#if DEBUG
let provider: AppCheckClient.Provider =
  ProcessInfo.processInfo.environment["APP_CHECK_DEBUG_TOKEN"].map { .debug(token: $0) } ?? .appAttest
#else
let provider: AppCheckClient.Provider = .appAttest
#endif
let appCheck = AppCheckClient(baseURL: baseURL, provider: provider)
```

Nunca compiles un token de depuración en una compilación de producción (release).

## Compilaciones y entornos

| Compilación | Entorno de App Attest | Configuración del servidor |
| --- | --- | --- |
| Ejecución desde Xcode | development | `allowDevelopment: true` (solo servidor de desarrollo) |
| TestFlight | production | configuración de producción |
| App Store | production | configuración de producción |
| Simulador | no disponible | token de depuración |

Los tokens procedentes de claves de desarrollo son rechazados por servidores sin `allowDevelopment`, aunque compartan el mismo secreto.

## Despliegue gradual

Apple recomienda introducir App Attest de forma gradual, porque una gran ráfaga de claves nuevas puede verse limitada por cuota temporal. Empieza en [modo de solo registro](/app-check-lib/es/guide/production/#despliegue-en-modo-de-solo-registro): los usuarios obtienen sus claves a lo largo de varios días mientras todavía no se bloquea nada.

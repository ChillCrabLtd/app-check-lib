---
title: Desarrollo y pruebas
description: Configura un servidor de desarrollo separado, usa tokens de depuración en simuladores, emuladores y CI, y resuelve los fallos más habituales.
---

Las verificaciones de producción son estrictas a propósito: las compilaciones ejecutadas desde Xcode, los APK instalados externamente, los simuladores y los emuladores fallarán. Ejecuta un **servidor de desarrollo separado** con reglas más flexibles; nunca relajes producción.

## Qué necesita cada compilación

| Compilación | iOS | Android |
| --- | --- | --- |
| Simulador, emulador, CI | token de depuración | token de depuración |
| Ejecución desde Xcode en un dispositivo | `ios.allowDevelopment: true` | n/a |
| Compilación debug en un dispositivo (Android Studio) | n/a | SHA-256 del keystore de depuración en `certificateSha256Digests`; con Play Integrity también `appRecognition: ['PLAY_RECOGNIZED', 'UNRECOGNIZED_VERSION']` |
| Respuestas de prueba de Play Console | n/a | `playIntegrity.allowTestResponses: true` |
| TestFlight, pruebas internas de Play | configuración de producción | configuración de producción (clave de firma de la app de Play Console) |

Configuración de un servidor de desarrollo, tal como la construyen los ejemplos:

```ts
const development = process.env.NODE_ENV !== 'production';

createAppCheck({
  secret: process.env.APP_CHECK_SECRET!, // un secreto distinto al de producción
  store,
  ios: { teamId, bundleId, allowDevelopment: development },
  android: {
    packageName,
    certificateSha256Digests: development ? [releaseDigest, debugKeystoreDigest] : [releaseDigest],
    playIntegrity: {
      responseKeys,
      hardwareKey: {},
      ...(development && { appRecognition: ['PLAY_RECOGNIZED', 'UNRECOGNIZED_VERSION'], allowTestResponses: true }),
    },
  },
  debugTokens: development ? process.env.APP_CHECK_DEBUG_TOKENS?.split(',') : undefined,
  exposeErrorDetails: development, // el motivo específico en las respuestas de error
});
```

## Tokens de depuración

Un token de depuración es un secreto (de al menos 32 caracteres; un UUID sirve) que una compilación intercambia por un token sin atestarse. Quien lo posea puede entrar, así que:

- configura `debugTokens` **solo en servidores de desarrollo**,
- asigna uno distinto a cada desarrollador o trabajo de CI, para poder revocarlo individualmente,
- mantenlos fuera de las compilaciones de producción (`#if DEBUG` en iOS, `BuildConfig.DEBUG` en Android).

```bash
uuidgen   # uno por desarrollador o trabajo de CI
```

```ts
debugTokens: ['3f1c…-developer-alice', '9a7e…-ci'],
```

Los tokens emitidos por esta vía llevan `debug: true` y no requieren prueba de solicitud. Un servidor **sin** `debugTokens` los rechaza, aunque comparta el mismo secreto, y responde `404` en la ruta `debug`.

## Probar el protocolo a mano

Con un token de depuración puedes llamar al backend con `curl`:

```bash
# 1. Intercambiar el token de depuración por un token de app check
curl -s -X POST http://localhost:3000/app-check/debug \
  -H 'content-type: application/json' \
  -d '{"debugToken":"<uno de debugTokens>","platform":"ios"}'
# → {"token":"eyJ…","expiresIn":3600,"expiresAt":1765…}

# 2. Llamar a la API con él (los tokens de depuración no requieren prueba)
curl -s http://localhost:3000/api/hello -H 'x-app-check: eyJ…'
```

## Probar tu backend

En pruebas automatizadas, un token de depuración es la forma más sencilla de obtener un llamante válido. Tanto `MemoryStore` como el servicio (`now`) aceptan un reloj personalizado, lo que permite probar caducidades sin esperar:

```ts
let clock = Date.now();
const appCheck = createAppCheck({
  secret: 'test-secret-test-secret-test-secret-0123',
  store: new MemoryStore(() => clock),
  ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app' },
  debugTokens: ['debug-token-debug-token-debug-token-0001'],
  now: () => clock,
});

const { token } = await appCheck.exchangeDebugToken({ debugToken: 'debug-token-debug-token-debug-token-0001', platform: 'ios' });
clock += 3601 * 1000; // el token ya ha caducado
```

## Solución de problemas

Activa `exposeErrorDetails` en el servidor de desarrollo, o registra `event.reason` en `onEvent`: el motivo indica exactamente qué comprobación falló. La página de [códigos de error](/app-check-lib/es/reference/errors/) detalla qué significa cada código y qué debe hacer el cliente.

| Síntoma | Causa probable |
| --- | --- |
| iOS `attestation_rejected`, `"development-environment keys are not accepted"` | Una compilación desde Xcode contra un servidor sin `allowDevelopment` |
| iOS `attestation_rejected`, `"attestation is for a different app"` | `teamId` o `bundleId` incorrectos |
| Android `"app signing certificate is not accepted"` | Se configuró el SHA-256 de la clave de carga o de depuración en vez del de la clave de firma de la app |
| Android `"app recognition verdict UNRECOGNIZED_VERSION is not accepted"` | Compilación instalada externamente: añade `'UNRECOGNIZED_VERSION'` en el servidor de desarrollo |
| Android `"verdict is a Play Console test response"` | Activa `allowTestResponses` solo en el servidor de desarrollo |
| Android `"verified boot state is unverified"` / `"bootloader is unlocked"` | Dispositivo de pruebas desbloqueado: usa uno bloqueado o un token de depuración |
| `proof_invalid`, `"proof signature is invalid"` | El host difiere (configura `proofHosts`), se reescribió la ruta o la query, o `Authorization` cambió tras firmar |
| `proof_invalid`, `"request body does not match the signed digest"` | Algún middleware analizó y volvió a serializar el cuerpo antes de la verificación |
| `proof_invalid`, `"proof timestamp is outside the accepted window"` | El reloj del dispositivo está muy desfasado y no ha renovado token desde entonces; los clientes se resincronizan al renovar |
| `misconfigured` al iniciar | Lee el mensaje de error: indica exactamente la opción problemática |

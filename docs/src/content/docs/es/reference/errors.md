---
title: Códigos de error
description: Referencia de todos los códigos de AppCheckError, códigos de estado HTTP y acciones esperadas del cliente.
---

Cada fallo es un `AppCheckError` con un `code`, un `status` HTTP fijo, un `publicMessage` genérico seguro para enviar y un `message` específico para tus registros. `appCheck.errorResult(error)` convierte cualquier error en una respuesta:

```json
{ "error": { "code": "token_expired", "message": "The app check token has expired." } }
```

Los códigos 4xx indican al cliente cómo actuar. Los códigos 5xx señalan un problema del lado del servidor: su configuración, un error de programación o un proveedor inaccesible.

## Intercambios (`/app-check/*`)

| Código | Estado | Significado | Qué debe hacer el cliente |
| --- | --- | --- | --- |
| `invalid_request` | 400 | Campo faltante, mal formado o demasiado grande | Corrige el cliente; no reintentes tal cual |
| `payload_too_large` | 413 | El cuerpo supera el límite | Corrige el cliente |
| `invalid_challenge` | 400 | Desafío caducado, ya usado o no emitido por este servidor | Solicita un desafío nuevo y vuelve a intentarlo |
| `attestation_rejected` | 403 | La atestación falló una comprobación (app, dispositivo, entorno, política) | No reintentes en bucle; el motivo está en los registros del servidor |
| `assertion_rejected` | 403 | Una firma de renovación no se verificó (clave incorrecta o aserción de iOS reutilizada) | Suele ser un error del cliente; si persiste, atesta una clave nueva |
| `unknown_key` | 401 | El servidor no conoce esta clave (caducada, eliminada o nunca registrada) | Descarta la clave y atesta una nueva |
| `reattestation_required` | 401 | La clave necesita una nueva atestación o la política cambió | Descarta la clave y atesta una nueva |
| `provider_unavailable` | 503 | La API de Google o la lista de revocación de Android no están accesibles | Espera antes de reintentar respetando `Retry-After` |
| `platform_not_configured` | 404 | El servidor no tiene `ios`, no tiene `android` o no usa este flujo de Android | Corrige la configuración del servidor o del cliente |
| `not_found` | 404 | Ruta desconocida, o `debug` en un servidor sin tokens de depuración | Comprueba la URL |
| `method_not_allowed` | 405 | No es un `POST` | Usa `POST` |

## Solicitudes a la API (`check`, `checkRequest`)

| Código | Estado | Significado | Qué debe hacer el cliente |
| --- | --- | --- | --- |
| `token_missing` | 401 | Falta la cabecera `X-App-Check` | Obtén un token |
| `token_invalid` | 401 | Firma incorrecta, emisor erróneo o token de depuración/desarrollo no aceptado aquí | Descarta el token, renueva y reintenta una vez |
| `token_expired` | 401 | El token ha caducado | Renueva y reintenta una vez |
| `proof_missing` | 401 | Falta la cabecera `X-App-Check-Proof` | Firma la solicitud |
| `proof_invalid` | 401 | Firma incorrecta, host erróneo, cuerpo distinto, marca de tiempo fuera de ventana o nonce reutilizado | Renueva el token (resincroniza el reloj), vuelve a firmar y reintenta una vez |
| `payload_too_large` | 413 | El cuerpo supera `maxBodyBytes` en la verificación de prueba | Usa `verifyBody: false` en rutas de subida |

## Códigos del servidor

| Código | Estado | Significado |
| --- | --- | --- |
| `misconfigured` | 500 | Lanzado por `createAppCheck` al iniciar ante una configuración inválida, o en tiempo de ejecución si la API se llama incorrectamente (p. ej. `check` sin `body`) |
| `internal_error` | 500 | Error inesperado, como una caída del almacén. El error original está en `error` dentro de `onEvent` |

## Ver el motivo

El campo `message` en las respuestas es genérico a propósito: un motivo detallado ayuda a los atacantes a ajustar sus intentos. Para verlo:

- registra `event.reason` en `onEvent` (siempre disponible), o
- establece `exposeErrorDetails: true` en un servidor de **desarrollo** para incluirlo en las respuestas.

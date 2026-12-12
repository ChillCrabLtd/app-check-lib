---
title: Paso a producción
description: Despliega la atestación de apps de forma segura en modo de solo registro, verifica la lista de comprobación para producción y monitoriza las señales clave.
---

Activar la atestación de apps delante de una API existente es un despliegue progresivo, no un interruptor: las versiones antiguas de la app sin el cliente, los dispositivos que no pueden atestarse y los errores de configuración solo aparecen con tráfico real. La biblioteca incluye un **modo de solo registro** precisamente para esto.

## Despliegue en modo de solo registro

```mermaid
flowchart LR
    A["1. Publica el cliente<br/>en una versión nueva"] --> B["2. Servidor: enforce: false<br/>(solo registro)"]
    B --> C["3. Observa en onEvent<br/>qué versiones y dispositivos fallan"]
    C --> D["4. Activa enforce primero<br/>en rutas sensibles"]
    D --> E["5. enforce: true<br/>en todas partes"]
```

Con `enforce: false`, una solicitud que falla en `check` o `checkRequest` **no** se rechaza: se notifica a través de `onEvent` (con `enforced: false`) y continúa como `{ verified: false }`, sin `caller`. Los intercambios nunca se relajan: un dispositivo que falla la atestación tampoco recibe token.

```ts
createAppCheck({ /* … */ enforce: false });

const result = await appCheck.check(input);
if (result.verified) {
  // result.caller es confiable
} else {
  // déjalo pasar como antes de app check, pero no concedas privilegios:
  // sin recompensas ni identidad de límite de tasa derivada del token
}
```

Las rutas que conceden algún recurso pueden exigir verificación incluso mientras el resto está en modo de solo registro:

```ts
await appCheck.check(input, { enforce: true }); // lanza error si falla, sin importar la configuración global
```

Cuando los registros muestren que las versiones actuales de la app pasan correctamente, establece `enforce: true` (el valor predeterminado) y exige actualización para las versiones sin el cliente.

## Lista de comprobación para producción

- [ ] `APP_CHECK_SECRET` es aleatorio y distinto entre desarrollo y producción.
- [ ] Sin `allowDevelopment`, `debugTokens`, resúmenes del keystore de depuración, `UNRECOGNIZED_VERSION` ni `allowTestResponses` en producción.
- [ ] `certificateSha256Digests` contiene la **clave de firma de la app** de Play Console.
- [ ] Varias instancias comparten un mismo almacén y su método `add` es atómico.
- [ ] Límites de tasa: por IP en `/app-check/*` y por `caller.deviceId` en la API.
- [ ] `oneTimeProofs` activado (requiere almacén compartido), o claves de idempotencia en operaciones no idempotentes: de lo contrario, una solicitud capturada puede reenviarse dentro de `proofMaxAgeSeconds` (60 s).
- [ ] `proofHosts` enumera tus nombres de host públicos de la API en todos los servicios que verifiquen tokens.
- [ ] `onEvent` registra los rechazos y genera alertas ante `warning`; `exposeErrorDetails` está desactivado.
- [ ] `enforce` está activado (valor predeterminado) una vez que el modo de solo registro confirme que las versiones actuales pasan.
- [ ] Android con Play Integrity: `hardwareKey` activado (cliente: `attestKey = true`).
- [ ] Android: las atestaciones diarias de Play Integrity caben en la cuota de la app. Con `googleApi`, `maxDecodesPerMinute` limita las decodificaciones.
- [ ] Atestación de claves de Android: la lista de revocación se mantiene actualizada; hay alertas para su advertencia de obsolescencia.

## Monitorización

Vigila estas señales en tus registros o métricas (todas proceden de `onEvent`):

| Señal | Qué puede significar |
| --- | --- |
| Aumento de `attestation_rejected` en una plataforma | Un cambio de configuración, una nueva versión del SO o un ataque: revisa `reason` |
| Muchos `unknown_key` / `reattestation_required` | Claves que caducan (`keyTtlSeconds`, `reattestAfterSeconds`) o un almacén que perdió datos |
| `provider_unavailable` | Apple, Google o la lista de revocación inaccesibles; los clientes esperan antes de reintentar |
| `internal_error`, `misconfigured` | Un error de programación o de configuración de tu lado |
| `warning` en un intercambio | P. ej., no se ha podido actualizar la lista de revocación de Android durante días |
| Muchas solicitudes desde un mismo `caller.deviceId` | Un solo dispositivo generando abuso: un límite de tasa por dispositivo lo detiene |

## Revocar un dispositivo

El registro de clave de un dispositivo se guarda bajo su `deviceId`. Eliminarlo impide que esa clave renueve tokens:

```ts
await store.delete(caller.deviceId); // p. ej. "ios:…" o "android:…"
```

Los tokens ya emitidos siguen siendo válidos hasta que caduquen (una hora por defecto), y la app puede atestar una clave nueva, que obtendrá un nuevo `deviceId`. Para bloquear a alguien de forma definitiva, bloquea su **cuenta**, no un ID de dispositivo.

## Valores predeterminados útiles

| Opción | Valor predeterminado | Significado |
| --- | --- | --- |
| `tokenTtlSeconds` | 3600 | Duración del token |
| `challengeTtlSeconds` | 300 | Duración del desafío |
| `proofMaxAgeSeconds` | 60 | Diferencia máxima permitida entre la marca de tiempo de la prueba y el reloj del servidor |
| `clockSkewSeconds` | 60 | Tolerancia en marcas de tiempo de certificados y tokens |
| `oneTimeChallenges` | `true` con almacén | Un desafío solo se acepta una vez |
| `oneTimeProofs` | `false` | Rechaza el reenvío exacto de una solicitud dentro de la ventana de prueba |
| `ios.keyTtlSeconds` | 90 días | Las claves de iOS sin uso se olvidan |
| `android.*.reattestAfterSeconds` | 30 días | Las claves de Android vuelven a atestarse |

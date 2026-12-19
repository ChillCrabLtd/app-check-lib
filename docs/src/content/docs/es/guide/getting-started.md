---
title: Primeros pasos
description: Pon en marcha un backend funcional con @chillcrab/app-check en pocos minutos y conoce la estructura de una integración completa.
---

Esta página te permite poner en marcha un backend funcional en pocos minutos y muestra la forma general de una integración completa. Las páginas siguientes detallan cada parte.

## Qué necesitas

- **Node.js 26.14.0 o posterior**, o **Cloudflare Workers**. La biblioteca no tiene dependencias en tiempo de ejecución.
- Para iOS: una cuenta de Apple Developer y la capacidad **App Attest** habilitada en tu App ID.
- Para Android: el **nombre de paquete** de la app y el SHA-256 de su **clave de firma de la app** (Play Console → Probar y publicar → Integridad de la app → Firma de la app). Para Play Integrity, la API activada en Play Console.

## Instalación

```bash
npm install @chillcrab/app-check
```

```ts
import { MemoryStore, createAppCheck } from '@chillcrab/app-check'; // o require(...)
```

## La integración de un vistazo

```mermaid
flowchart TB
    subgraph App["Tu app (iOS / Android)"]
        Client["AppCheckClient<br/>(cliente de referencia, copiado en la app)"]
    end
    subgraph Backend["Tu backend"]
        Exchanges["POST /app-check/*<br/>appCheck.handle / fetch"]
        Check["Middleware en rutas API<br/>appCheck.check / checkRequest"]
        API["Tus controladores API<br/>(caller.deviceId, caller.platform)"]
        Store[("Almacén<br/>claves de dispositivos, desafíos usados")]
    end
    Client -- "challenge, attest, refresh" --> Exchanges
    Exchanges --- Store
    Client -- "X-App-Check + X-App-Check-Proof" --> Check
    Check --> API
```

Hay cuatro piezas que conectar:

1. **Configurar** el servicio una vez con `createAppCheck(...)`: tu secreto, un almacén y las secciones `ios` y `android`. [Backend →](/app-check-lib/es/guide/backend/)
2. **Montar las rutas de intercambio** bajo `/app-check/`: la app obtiene allí desafíos y tokens. Una sola llamada gestiona todas.
3. **Verificar cada solicitud a la API** en un middleware, antes de que se ejecuten tus controladores. Si la verificación pasa, obtienes el objeto `caller` verificado.
4. **Añadir el cliente** a tus apps. El repositorio incluye clientes de referencia para [iOS](/app-check-lib/es/guide/ios/) (Swift) y [Android](/app-check-lib/es/guide/android/) (Kotlin) listos para copiar en tu app.

## Backend mínimo

```ts
import { createServer, type ServerResponse } from 'node:http';
import { AppCheckError, MemoryStore, createAppCheck, type AppCheckHttpResult } from '@chillcrab/app-check';

const appCheck = createAppCheck({
  secret: process.env.APP_CHECK_SECRET!, // aleatorio, mínimo 32 caracteres
  store: new MemoryStore(), // solo para un proceso; consulta "Backend" para Redis o SQL
  ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app' },
  android: {
    packageName: 'com.example.app',
    certificateSha256Digests: ['AB:CD:…'], // clave de firma de la app, desde Play Console
    playIntegrity: {
      responseKeys: { decryptionKey: process.env.PI_DECRYPTION_KEY!, verificationKey: process.env.PI_VERIFICATION_KEY! },
      hardwareKey: {}, // recomendado: la clave del dispositivo debe residir en hardware seguro
    },
  },
});

createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', 'http://localhost');
  try {
    // Sin límite y leído de antemano para ser breve: el ejemplo de backend limita el tamaño
    // y lee el cuerpo solo después de que la firma de la prueba sea válida.
    const body = Buffer.concat(await req.toArray());

    // 1. Intercambios: challenge, ios/attest, ios/assert, android/..., debug.
    if (url.pathname.startsWith('/app-check/')) {
      if (req.method !== 'POST') throw new AppCheckError('method_not_allowed');
      return send(res, await appCheck.handle(url.pathname.slice('/app-check/'.length), parseJson(body)));
    }

    // 2. Todo lo demás: se requiere un token válido y una prueba de solicitud.
    const result = await appCheck.check({
      token: req.headers['x-app-check'] as string | undefined,
      proof: req.headers['x-app-check-proof'] as string | undefined,
      host: req.headers.host,
      method: req.method ?? 'GET',
      path: url.pathname + url.search,
      authorization: req.headers.authorization,
      body,
    });
    if (!result.verified) throw result.error; // solo en modo de solo registro; consulta "Paso a producción"
    return send(res, { status: 200, headers: {}, body: { hello: result.caller.deviceId } });
  } catch (error) {
    return send(res, appCheck.errorResult(error)); // 4xx/5xx con { error: { code, message } }
  }
}).listen(3000);

function parseJson(body: Buffer): unknown {
  try {
    return body.length === 0 ? {} : JSON.parse(body.toString('utf8'));
  } catch {
    throw new AppCheckError('invalid_request', 'body is not valid JSON');
  }
}

function send(res: ServerResponse, result: AppCheckHttpResult): void {
  res.writeHead(result.status, { 'content-type': 'application/json', ...result.headers });
  res.end(JSON.stringify(result.body));
}
```

El [ejemplo de backend](https://github.com/ChillCrabLtd/app-check-lib/tree/main/examples/backend) es la versión lista para producción de este archivo, y la página de [Backend](/app-check-lib/es/guide/backend/) muestra ejemplos con Express, Hono y Cloudflare Workers.

## Ejecutar el backend de ejemplo

El repositorio incluye un backend completo que puedes ejecutar en local:

```bash
git clone https://github.com/ChillCrabLtd/app-check-lib.git
cd app-check-lib && bun install
cp examples/backend/.env.example examples/backend/.env   # luego complétalo
bun run example:backend
```

Expone las rutas de intercambio bajo `/app-check/` y una pequeña API protegida bajo `/api/`. Apunta el cliente de referencia de iOS o Android hacia él, o utiliza un [token de depuración](/app-check-lib/es/guide/testing/#tokens-de-depuración) desde un simulador.

## Próximos pasos

| Quieres… | Lee |
| --- | --- |
| Entender primero cómo encajan las piezas | [Cómo funciona](/app-check-lib/es/guide/how-it-works/) |
| Configurar el servidor correctamente (almacén, frameworks, múltiples instancias) | [Backend](/app-check-lib/es/guide/backend/) |
| Añadir App Attest a la app de iOS | [App de iOS](/app-check-lib/es/guide/ios/) |
| Elegir y configurar Play Integrity o atestación de claves | [App de Android](/app-check-lib/es/guide/android/) |
| Probar en simuladores, emuladores y compilaciones de depuración | [Desarrollo y pruebas](/app-check-lib/es/guide/testing/) |
| Desplegar sin romper versiones antiguas de la app | [Paso a producción](/app-check-lib/es/guide/production/) |
| Escribir un cliente en otro lenguaje (Flutter, React Native…) | [Protocolo HTTP](/app-check-lib/es/reference/http-api/) |
| Dejar que un agente de IA realice la integración | [Skill para agentes de IA](/app-check-lib/es/guide/ai-agents/) |

---
title: Cómo funciona
description: Cómo Apple App Attest, Google Play Integrity y la atestación de claves de Android demuestran que las solicitudes provienen de tu app móvil genuina en un dispositivo real.
---

Esta página explica, sin dar por sentado conocimientos previos de seguridad, cómo tu backend puede distinguir tu app real de todo lo demás que la llama. Cubre las tres tecnologías sobre las que se construye la biblioteca —Apple App Attest, Google Play Integrity y la atestación de claves de Android— y cómo las convierte en una verificación para cada solicitud a la API.

## El problema

Tu app móvil se comunica con tu API a través de internet. Cualquiera puede hacer lo mismo:

- un script que repite solicitudes copiadas del tráfico de red de la app,
- una copia modificada de tu app, reempaquetada con trampas o anuncios,
- una granja de bots que ejecuta tu app en emuladores,
- alguien que extrajo la clave de API del binario de tu app.

Una clave de API o un «secreto» oculto dentro de la app no detiene nada de esto. Todo lo que se distribuye dentro de la app puede extraerse y, una vez extraído, puede usarse desde cualquier lugar.

Lo que necesitas es que la propia solicitud demuestre: **«Provengo de la app genuina, publicada por ti, ejecutándose en un dispositivo real y sin modificar».**

## La idea: dejar que el hardware del teléfono responda por ella

Los teléfonos modernos tienen un pequeño chip aislado, o un área aislada del chip principal, que ni siquiera el propio sistema operativo del teléfono puede leer:

- el **Secure Enclave** en iPhone y iPad,
- el **TEE** (Trusted Execution Environment) o un elemento seguro **StrongBox** en Android.

Este hardware puede crear una clave criptográfica cuya parte privada nunca sale del chip. Las apps pueden pedirle que firme datos, pero nadie puede copiar la clave hacia afuera, ni siquiera alguien con control total sobre el teléfono.

El segundo ingrediente es un tercero de confianza, Apple o Google, que ha comprobado el chip y la app y está dispuesto a declararlo en un documento firmado. Esa declaración firmada es una **atestación**.

:::tip[Una analogía]
Piensa en un notario. El chip del teléfono es una persona con una huella dactilar imposible de falsificar (la clave). Apple o Google es el notario que comprueba el documento de identidad de esa persona una vez y sella un certificado: «esta huella pertenece a la app real X en un dispositivo genuino». A partir de entonces, una huella nueva en cada carta (una firma en cada solicitud) basta para saber quién la escribió.
:::

## Apple App Attest (iOS)

App Attest forma parte del framework DeviceCheck de Apple.

```mermaid
sequenceDiagram
    autonumber
    participant App as Tu app iOS
    participant SE as Secure Enclave
    participant Apple as Servidores de Apple
    participant API as Tu backend
    App->>SE: Crear una clave nueva
    App->>API: Pedir un desafío
    API-->>App: desafío (aleatorio, caduca en 5 minutos)
    App->>Apple: Atestar esta clave para este desafío
    Apple->>SE: Comprobar el dispositivo y la app
    Apple-->>App: Atestación: cadena de certificados firmada por Apple
    App->>API: keyId + challenge + attestation
    API->>API: Comprobar firma de Apple, App ID y desafío
    API-->>App: Token
```

**Qué demuestra la atestación de Apple:**

- La clave reside en el Secure Enclave de un **dispositivo Apple genuino**.
- La clave fue creada por **tu app**: Apple escribe tu App ID (`<Team ID>.<bundle ID>`) en ella. Una app refirmada o modificada tiene una identidad distinta, o directamente ninguna atestación válida.
- Es **reciente**: incluye un hash del desafío que tu servidor acaba de emitir, de modo que una atestación antigua no puede reutilizarse.

**Después de eso**, la app no vuelve a consultar a Apple. Firma datos con la misma clave («aserciones»), y cada firma lleva un contador que solo aumenta, por lo que una firma anterior no puede enviarse de nuevo.

Apple mantiene dos entornos. Las compilaciones ejecutadas desde Xcode se atestan en el entorno de **desarrollo**, mientras que las de App Store, TestFlight y ad hoc se atestan en **producción**. La biblioteca rechaza las claves de desarrollo a menos que las permitas (`ios.allowDevelopment`).

:::note[Qué no puede hacer App Attest]
Demuestra qué app y qué dispositivo son. No demuestra que la app se esté ejecutando sin alteraciones en este preciso instante: en un dispositivo con jailbreak, un atacante aún puede controlar tu app genuina (por ejemplo, con una herramienta de hooking) y hacer que firme lo que quiera. Siguen siendo necesarios los límites de tasa por dispositivo y las validaciones en tu lógica de negocio.
:::

## Google Play Integrity (Android)

Play Integrity es un servicio de Google Play. La app solicita a Google Play en el dispositivo un **veredicto de integridad**: un token firmado y cifrado por Google que describe la app y el dispositivo.

```mermaid
sequenceDiagram
    autonumber
    participant App as Tu app Android
    participant KS as Android Keystore
    participant Play as Google Play
    participant API as Tu backend
    App->>API: Pedir un desafío
    API-->>App: desafío
    App->>KS: Crear una clave de dispositivo
    App->>Play: Solicitar veredicto para hash(challenge + clave)
    Play-->>App: Token de integridad (firmado y cifrado por Google)
    App->>API: challenge + token + clave pública + firma
    API->>API: Descifrar y verificar veredicto, hash y firma
    API-->>App: Token + keyId
```

**Qué indica el veredicto:**

| Campo del veredicto | Significado | Política predeterminada |
| --- | --- | --- |
| `appRecognitionVerdict` | `PLAY_RECOGNIZED`: el binario exacto que distribuyó Google Play. `UNRECOGNIZED_VERSION`: tu paquete y certificado, pero una compilación que Play nunca vio | Solo `PLAY_RECOGNIZED` |
| Certificado de firma de la app | El SHA-256 de la clave con la que se firmó la app | Debe ser el tuyo |
| `deviceRecognitionVerdict` | `MEETS_DEVICE_INTEGRITY`: un dispositivo Android genuino certificado por Play. `MEETS_STRONG_INTEGRITY`: además incluye integridad de arranque respaldada por hardware y un parche de seguridad reciente. `MEETS_BASIC_INTEGRITY`: puede estar rooteado o desbloqueado | `MEETS_DEVICE_INTEGRITY` |
| `appLicensingVerdict` | Instalada o comprada desde Google Play | No requerido |
| Hash de solicitud o nonce | Para qué solicitó la app el veredicto | Debe coincidir con este desafío y esta clave del dispositivo |

La biblioteca vincula el veredicto **tanto** al desafío del servidor como a la clave del dispositivo de la app: la app pide a Play un veredicto sobre `hash(challenge + public key)`. Un veredicto obtenido en un teléfono no puede reutilizarse para una clave alojada en otro lugar.

**Dos formas de decodificar el token.** Google cifra los veredictos. Tu servidor puede descifrar por sí mismo las solicitudes *clásicas* con las **claves de respuesta** que descargas desde Play Console (sin llamar a Google). Como alternativa, la API `decodeIntegrityToken` de Google decodifica tanto solicitudes clásicas como *estándar*, usando una cuenta de servicio de Google Cloud.

**Cuota.** Cada veredicto consume una solicitud de la cuota diaria de Play Integrity de la app (10 000 por defecto). Por eso el dispositivo se atesta una vez y luego renueva tokens con su clave, sin costo de cuota.

:::caution[Activa hardwareKey]
Play Integrity avala la app y el dispositivo, pero no dónde se guarda la clave de la app. Con `playIntegrity.hardwareKey`, la app también envía el certificado de hardware de la clave (consulta la siguiente sección), para que el servidor sepa que la clave no puede copiarse fuera del dispositivo. Se recomienda activarlo en producción.
:::

## Atestación de claves de Android

Los dispositivos Android con hardware seguro pueden demostrar hechos sobre una clave usando **únicamente ese hardware**, sin Google Play y sin ninguna llamada de red. Esta función existe desde Android 7; el cliente de referencia para Android usa el mismo `minSdk 24`.

Cuando la app crea una clave en Android Keystore con un *desafío de atestación*, el TEE o StrongBox emite una **cadena de certificados** para ella:

```mermaid
flowchart LR
    Root["Raíz de atestación<br/>de hardware de Google"] --> Inter["CA intermedia<br/>(Google o fabricante)"]
    Inter --> Attest["Clave de atestación del dispositivo<br/>(fábrica o Remote Key Provisioning)"]
    Attest --> Leaf["Clave de tu app<br/>+ descripción de clave"]
```

El certificado hoja incluye una **descripción de la clave**, escrita por el hardware seguro:

- el **desafío** que pasó la app (frescura),
- el **nombre de paquete y el resumen del certificado de firma** de la app que creó la clave,
- el **estado de arranque verificado**: si el bootloader está bloqueado y si el sistema operativo es el firmado por el fabricante,
- el **nivel de seguridad**: TEE o StrongBox (se rechazan claves por software),
- el **nivel de parche** del sistema operativo.

El servidor comprueba la cadena hasta los certificados raíz publicados por Google. Funciona sin conexión y no tiene cuota. También funciona en dispositivos sin Google Play, por lo que es la opción adecuada para apps distribuidas fuera de Play Store.

:::caution[Keyboxes filtrados]
Los dispositivos más antiguos recibieron su clave de atestación en fábrica («keybox»), y algunas de esas claves se han filtrado. Hasta que Google revoca una clave filtrada, quien la posea puede falsificar atestaciones. La biblioteca consulta la lista de revocación de Google. Para la garantía más fuerte, `requireRemoteProvisioning` solo acepta claves emitidas mediante Remote Key Provisioning, que Google emite por periodos cortos y puede revocar por dispositivo. Los dispositivos antiguos que no dispongan de ello serán rechazados.
:::

## Cuál utilizar

| | App Attest | Play Integrity | Atestación de claves |
| --- | --- | --- | --- |
| Plataforma | iOS 14+ (el cliente de ejemplo apunta a iOS 15+) | Android con Google Play | Android, con o sin Google Play |
| Quién avala | Apple | Google Play | El hardware seguro del dispositivo, certificado por Google |
| Demuestra la app | Team ID + bundle ID | Paquete + certificado de firma + binario exacto de Play | Paquete + certificado de firma |
| Demuestra el dispositivo | Dispositivo Apple genuino | Dispositivo certificado por Play, sin modificar | Bootloader bloqueado, SO verificado |
| Llamada de red por atestación | Apple | Google Play (y la API de Google con `googleApi`) | Ninguna |
| Cuota | Sin cuota por app, pero Apple puede limitar grandes ráfagas de claves nuevas: despliega gradualmente | Cuota diaria (10 000 por defecto) | Ninguna |
| Configuración | `ios` | `android.playIntegrity` | `android.keyAttestation` |

En Android se configura **exactamente uno** de los dos flujos. Si se aceptaran ambos, un atacante simplemente elegiría el más fácil.

## Qué aporta la biblioteca: una atestación y luego verificaciones rápidas

Preguntar a Apple o a Google en cada solicitud sería lento y agotaría las cuotas. La biblioteca atesta un dispositivo **una vez**, luego le entrega un **token** de vida corta y exige una **firma** en cada solicitud.

### Paso 1: atestar una vez

La app obtiene un desafío de tu servidor y atesta su nueva clave, tal como muestran los diagramas anteriores. El servidor guarda la clave pública del dispositivo (un **registro de clave**) y responde con un **token**: un JWT firmado válido durante una hora por defecto.

### Paso 2: renovar con una firma

Cuando el token caduca, la app no vuelve a atestarse. Firma un nuevo desafío con su clave (`ios/assert` o `android/assert`) y recibe un token nuevo. Eso no requiere ninguna llamada a Apple ni a Google. Cada pocas semanas (`reattestAfterSeconds`), o cuando cambia tu política, el servidor vuelve a pedir una atestación completa.

### Paso 3: cada solicitud a la API va firmada

El token por sí solo sería un secreto al portador: bastaría con copiarlo y usarlo en otro sitio. Por eso, cada solicitud incluye también una **prueba**: una firma, realizada con la clave del dispositivo, sobre la propia solicitud.

```mermaid
sequenceDiagram
    participant App as Tu app
    participant API as Tu backend
    App->>App: Firmar host, método, ruta, hora, nonce,<br/>hash del cuerpo y cabecera Authorization
    App->>API: Solicitud + X-App-Check (token) + X-App-Check-Proof
    API->>API: 1. Comprobar firma del token (sin almacén)
    API->>API: 2. Comprobar la prueba con la clave del token
    API->>API: 3. Comparar el cuerpo con su hash firmado
    API-->>App: Respuesta de tu API
```

El token contiene la clave pública del dispositivo, así que verificar la prueba no requiere consultar la base de datos. Una solicitud capturada en la red no puede modificarse (otra ruta, cuerpo o cuenta) sin romper la firma, y caduca aproximadamente al cabo de un minuto. `oneTimeProofs` rechaza incluso un reenvío idéntico dentro de ese minuto.

```mermaid
stateDiagram-v2
    [*] --> NoKey
    NoKey --> Registered: atestar (Apple / Google / hardware)
    Registered --> HasToken: token emitido
    HasToken --> HasToken: solicitudes API, cada una firmada
    HasToken --> Registered: token caducado, renovar con firma
    Registered --> NoKey: unknown_key o reattestation_required
```

## Contra qué protege

| Amenaza | ¿Detenida? | Cómo |
| --- | --- | --- |
| Scripts y bots llamando directamente a tu API | Sí | Sin atestación, no hay token |
| Una app modificada o reempaquetada | Sí | Su identidad de firma no es la tuya |
| Emuladores, simuladores, granjas de bots en dispositivos virtuales | Sí | No pueden atestarse (usa tokens de depuración para tus pruebas) |
| Reutilizar una atestación o una renovación | Sí | Los desafíos van firmados, caducan y son de un solo uso |
| Un token copiado fuera del dispositivo | Sí | Las solicitudes deben firmarse con la clave de hardware |
| Una solicitud capturada reenviada o alterada | Sí | Firma sobre toda la solicitud; `oneTimeProofs` contra reenvíos exactos |
| Tu app genuina controlada por una herramienta de hooking en un dispositivo con jailbreak o root | Parcialmente | La atestación demuestra app y dispositivo, no integridad en tiempo de ejecución. Limita por `caller.deviceId` y valida las reglas de negocio |
| Un dispositivo Android con un keybox filtrado aún no revocado | Parcialmente | Lista de revocación; `requireRemoteProvisioning` o `MEETS_STRONG_INTEGRITY` cierran esta brecha |
| Play Integrity sin `hardwareKey`, con clave extraída tras un veredicto válido | No | Activa `hardwareKey` |

La atestación de apps eleva enormemente el costo del abuso. No sustituye la autenticación, la autorización ni los límites de tasa: mantenlos y utiliza `caller.deviceId` como una señal adicional.

## Glosario

| Término | Significado |
| --- | --- |
| Desafío (`challenge`) | Un valor aleatorio generado por tu servidor, válido durante 5 minutos y de un solo uso. Demuestra que una atestación o firma es reciente. |
| Atestación | Una declaración firmada por Apple, Google o el hardware del dispositivo sobre una clave, una app y un dispositivo. |
| Clave del dispositivo | Una clave P-256 creada en el hardware seguro del dispositivo. Su parte privada nunca sale del dispositivo. |
| Registro de clave | Lo que guarda el servidor por cada clave del dispositivo: la clave pública y lo que estableció la atestación. |
| Token | Un JWT de corta duración que emite el servidor tras una atestación o renovación. Se envía en `X-App-Check`. |
| Prueba (`proof`) | Una firma hecha con la clave del dispositivo sobre una solicitud de la API. Se envía en `X-App-Check-Proof`. |
| Token de depuración | Un secreto que las compilaciones de desarrollo en simuladores y emuladores intercambian por un token. Nunca se usa en producción. |

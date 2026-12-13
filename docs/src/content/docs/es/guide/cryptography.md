---
title: Claves, certificados y confianza
description: Cómo funcionan las claves públicas y privadas, qué son los certificados raíz de Apple y Google, cómo se verifican las cadenas de certificados y por qué los atacantes no pueden falsificar atestaciones ni pruebas.
---

La atestación de apps se apoya en dos ideas sencillas de la criptografía de clave pública: los **pares de claves asimétricas** (una clave que firma y otra clave correspondiente que verifica) y las **cadenas de certificados** ancladas en los **certificados raíz de Apple y Google**. Esta página explica cómo encajan entre sí y por qué fracasa cada intento habitual de falsificación.

## Clave privada y clave pública

A diferencia de una contraseña o una clave de API —donde ambas partes comparten el mismo secreto—, la criptografía asimétrica genera un **par** de claves vinculadas matemáticamente (esta biblioteca usa **ECDSA sobre la curva P-256**):

- **Clave privada:** permanece en secreto en el dispositivo. Se utiliza para crear una **firma digital** sobre cualquier mensaje.
- **Clave pública:** se comparte libremente con tu servidor. Cualquiera que la tenga puede **verificar** que una firma fue creada por la clave privada correspondiente para ese mensaje exacto.

```mermaid
flowchart LR
    Msg["Mensaje<br/>(desafío o solicitud HTTP)"] --> Sign["Firmar con clave privada<br/>(en el hardware del teléfono)"]
    Sign --> Sig["Firma digital"]
    Msg --> Verify["Verificar con clave pública<br/>(en tu backend)"]
    Sig --> Verify
    Verify --> Res["Válida solo si coinciden<br/>la clave y cada byte"]
```

Tres propiedades hacen que esto funcione:

1. **Relación unidireccional:** calcular la clave pública a partir de la clave privada es instantáneo, pero calcular la clave privada a partir de la clave pública —o a partir de millones de firmas— es matemáticamente inviable.
2. **Vinculación al mensaje:** cambiar un solo byte del mensaje (por ejemplo, cambiar `/orders/1` por `/orders/2`, o alterar el cuerpo JSON) hace que la verificación falle de inmediato.
3. **Sin secreto compartido en el servidor:** tu backend solo almacena la **clave pública** del dispositivo. Incluso si alguien leyera toda tu base de datos, seguiría sin poder firmar solicitudes como ese dispositivo.

### Por qué la clave privada debe vivir en el hardware

Si una app generara una clave privada normal por software (guardada en las preferencias de la app o en memoria), un atacante en un teléfono con root o en un emulador podría extraer el archivo de la clave y usarlo desde un servidor de bots.

En su lugar, iOS (**Secure Enclave**) y Android (**TEE** o **StrongBox**) generan la clave privada *dentro de un chip de hardware aislado*. El chip solo expone una operación a la app: *«aquí tienes un hash, fírmalo»*. No existe ninguna instrucción para leer o exportar los bytes de la clave privada fuera del chip.

## ¿Qué es un certificado?

Una clave pública por sí sola únicamente demuestra que *«quien firmó este mensaje posee la clave privada correspondiente»*. **No** demuestra *quién* generó esa clave: un atacante en un portátil puede generar un par de claves P-256 en un milisegundo.

Un **certificado** resuelve ese problema. Es un documento estructurado que contiene:

1. Una **clave pública** (la clave del titular),
2. **Afirmaciones** sobre esa clave (qué app la creó, si el chip es hardware genuino, si el gestor de arranque está bloqueado, el hash del desafío), y
3. Una **firma** sobre todos esos campos, realizada con la **clave privada de un emisor** de confianza.

Como la firma cubre tanto la clave pública como las afirmaciones, nadie puede modificar una afirmación (como sustituir el nombre de paquete o el desafío) sin invalidar la firma del emisor.

## Certificados raíz de Apple y Google

¿Cómo sabe tu backend que puede confiar en el emisor que firmó el certificado? Siguiendo una **cadena de certificados** hasta un **certificado raíz** en el que tu backend ya confía antes de que llegue cualquier solicitud.

- **Apple App Attest Root CA:** el certificado raíz de nivel superior de Apple para App Attest.
- **Google Hardware Attestation Root CAs:** los certificados raíz publicados por Google para Android Key Attestation (y las claves de firma y cifrado de Google para Play Integrity).

Estos certificados raíz están **fijados (integrados) dentro de `@chillcrab/app-check`**. Tu backend nunca confía en un certificado raíz enviado por el cliente: si un cliente incluye una raíz en su cadena, la biblioteca la descarta y comprueba únicamente contra las raíces fijadas de Apple o Google.

```mermaid
flowchart TB
    Root["CA raíz fijada<br/>(Apple o Google, integrada en la biblioteca)"]
    Inter["Certificado de CA intermedia<br/>(firmado por la CA raíz)"]
    Attest["Certificado de atestación de dispositivo / lote<br/>(firmado por la CA intermedia)"]
    Leaf["Certificado hoja: clave de tu app<br/>+ App ID, estado de arranque, desafío<br/>(firmado por la clave de atestación del dispositivo)"]

    Root -- "verifica la firma de" --> Inter
    Inter -- "verifica la firma de" --> Attest
    Attest -- "verifica la firma de" --> Leaf
```

Cuando tu servidor recibe una atestación, comprueba cada eslabón en orden:

1. ¿La **clave pública de la CA raíz fijada** verifica la firma de la **CA intermedia**?
2. ¿La **clave pública de la CA intermedia** verifica el siguiente certificado, hasta llegar al **certificado hoja**?
3. ¿Están todos los certificados dentro de sus fechas de validez y ninguno aparece en la **lista de revocación** de Google (Android)?
4. ¿Coinciden las afirmaciones del certificado hoja con **tu** app (`teamId` + `bundleId` en iOS; `packageName` + `certificateSha256Digests` en Android), un dispositivo bloqueado/verificado y **el desafío nuevo exacto** que acaba de emitir tu servidor?

Si se superan todos los pasos, tu backend obtiene una prueba criptográfica —avalada por Apple o Google— de que esa clave pública exacta reside en hardware genuino ejecutando tu app genuina.

:::note[¿Qué pasa con Play Integrity?]
Play Integrity aplica la misma idea de clave pública en un envoltorio distinto: Google Play firma (y cifra) un veredicto JSON con las claves de Google. Tu servidor verifica la firma de Google localmente con tus `responseKeys` (o mediante la API `decodeIntegrityToken` de Google) y comprueba que el `requestHash` del veredicto coincida con `hash(challenge + clave pública del dispositivo)`. Al activar `hardwareKey` también se añade la cadena de certificados de hardware descrita arriba.
:::

## Cómo intentan falsificarlo los atacantes —y por qué falla cada intento

| Intento de ataque | Qué intenta el atacante | Por qué falla |
| --- | --- | --- |
| **Falsificar una firma** | Adivinar o fabricar una firma para la clave pública de un dispositivo real sin tener la clave privada | Romper ECDSA P-256 exige resolver el problema del logaritmo discreto en curva elíptica, lo cual es computacionalmente inviable. |
| **Crear una cadena de certificados falsa** | Generar su propia CA raíz, emitir un certificado hoja afirmando tu App ID y desafío, y enviarlo | La biblioteca ignora las raíces enviadas por el cliente y verifica la cadena estrictamente contra las **CA raíz fijadas de Apple y Google**. Su raíz se rechaza con `attestation_rejected`. |
| **Alterar un certificado real** | Tomar un certificado válido de otra app o de un desafío antiguo y editar el App ID o el desafío en su interior | Modificar un solo byte rompe la firma de la CA emisora sobre el certificado hoja. La verificación falla de inmediato. |
| **Reproducir una atestación real** | Capturar la carga útil de `ios/attest` o `android/*` de un teléfono genuino y enviarla de nuevo | Toda atestación debe vincular un `challenge` aleatorio, firmado por el servidor, que caduca en 5 minutos y se marca como usado de forma atómica en el primer uso (`invalid_challenge`). |
| **Robar un token `X-App-Check` válido** | Extraer el JWT del tráfico de red o de la memoria y llamar a tu API desde un script | El token contiene la `publicKey` del dispositivo. Cada solicitud a la API exige además `X-App-Check-Proof`, firmado por la clave privada de hardware correspondiente. Sin el chip del teléfono, el token no sirve (`proof_invalid`). |
| **Modificar o reenviar una solicitud firmada** | Interceptar una solicitud válida y cambiar la ruta, el cuerpo JSON o el token de usuario `Authorization`, o reenviarla | `X-App-Check-Proof` firma el host, el método, la ruta+consulta, la marca de tiempo, el nonce, el SHA-256 del cuerpo sin procesar y el SHA-256 de `Authorization`. Cualquier cambio rompe la firma; las pruebas caducan a los 60 s y `oneTimeProofs` bloquea los reenvíos exactos. |
| **Usar una keybox de fábrica de Android filtrada** | Cargar una clave de atestación de fabricante filtrada en un dispositivo con root para emitir certificados de hardware | La biblioteca consulta automáticamente la **lista de revocación** de Google. Para lograr la máxima protección, activa `requireRemoteProvisioning` (atestación de claves) o `MEETS_STRONG_INTEGRITY` (Play Integrity), que solo aceptan claves aprovisionadas remotamente, por dispositivo y de corta duración. |

## Todo el flujo de un vistazo

```mermaid
sequenceDiagram
    autonumber
    participant Device as Hardware del teléfono (clave privada)
    participant CA as Apple / Google (CA raíz)
    participant Server as Tu backend (CA raíz fijada)

    Server-->>Device: 1. Desafío nuevo de un solo uso
    Device->>CA: 2. El hardware demuestra clave + app + desafío
    CA-->>Device: 3. Cadena de certificados firmada
    Device->>Server: 4. Cadena de certificados + desafío
    Server->>Server: 5. Verificar cadena hasta la CA raíz fijada<br/>Guardar clave pública del dispositivo, emitir token JWT
    Server-->>Device: 6. Token de corta duración (incluye clave pública)
    Device->>Server: 7. Solicitud a la API + token + firma con clave privada
    Server->>Server: 8. Verificar token y comprobar firma con clave pública<br/>(sin consulta a BD ni llamada a Apple/Google)
```

¿Quieres ver el mismo proceso como una historia visual rápida, sin términos criptográficos? Lee [Una historia del mundo real](/app-check-lib/es/guide/story/).

---
title: "Application Android"
description: "Choisissez entre Google Play Integrity et l'attestation de clé Android, configurez votre serveur et intégrez le client de référence Kotlin."
---

Android s'atteste selon **l'une** des deux méthodes, choisie côté serveur. Le client de référence, [`AppCheckClient.kt`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/android/AppCheckClient.kt) accompagné de [`PlayIntegrity.kt`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/android/PlayIntegrity.kt), prend en charge les deux (minSdk 24).

## 1. Choisir un flux

```mermaid
flowchart TD
    Q1{"L'app est-elle installée uniquement<br/>depuis Google Play ?"}
    Q1 -- oui --> Q2{"Voulez-vous le verdict de Google<br/>sur le binaire de l'app et l'appareil ?"}
    Q1 -- "non (autres boutiques, sideloading,<br/>appareils sans Google Play)" --> KA["Attestation de clé<br/>android.keyAttestation"]
    Q2 -- oui --> PI["Play Integrity + hardwareKey<br/>android.playIntegrity"]
    Q2 -- "non, la preuve matérielle suffit" --> KA
```

| | Play Integrity (`playIntegrity`) | Attestation de clé (`keyAttestation`) |
| --- | --- | --- |
| Nécessite Google Play sur l'appareil | Oui | Non |
| Vérifie le binaire exact issu de Play | Oui (`PLAY_RECOGNIZED`) | Non : package et certificat de signature |
| Verdict appareil | Celui de Google (`MEETS_DEVICE_INTEGRITY`…) | Celui du matériel (bootloader verrouillé, démarrage vérifié) |
| Appels par attestation | Google Play, plus l'API Google avec `googleApi` | Aucun |
| Quota | Quota quotidien Play Integrity | Aucun |

Le serveur n'accepte qu'un seul de ces deux flux. Changer plus tard renvoie automatiquement les appareils enregistrés via l'autre flux vers une nouvelle attestation.

## 2. Le certificat de signature de l'application

Les deux flux vérifient que l'application est signée avec **votre** clé. Récupérez le SHA-256 de la **clé de signature d'application** : avec la signature d'application par Google Play, il s'agit de la clé de Google, et non de votre clé d'importation.

- Play Console → Tester et publier → Intégrité de l'application → **Signature d'application** → Certificat de la clé de signature d'application → SHA-256.
- Pour les builds de débogage, le keystore de débogage :

```bash
keytool -list -v -keystore ~/.android/debug.keystore -alias androiddebugkey -storepass android
```

```ts
certificateSha256Digests: ['AB:CD:EF:…'], // hexadécimal avec ou sans deux-points, ou base64
```

## 3a. Play Integrity

### Play Console

1. Play Console → Intégrité de l'application → **API Play Integrity** : activez-la et associez un projet Google Cloud.
2. Choisissez comment le serveur décode les jetons :

| | `responseKeys` (recommandé pour commencer) | `googleApi` |
| --- | --- | --- |
| Décodé par | Votre serveur, localement | `decodeIntegrityToken` de Google |
| Types de requêtes | Classiques (par défaut côté client) | Classiques et standard |
| Mise en place | Play Console → Intégrité de l'application → API Play Integrity → Chiffrement des réponses → téléchargez les clés de **déchiffrement** et de **vérification** | Un compte de service dans le projet Cloud associé |
| Coût | Rien par décodage | Chaque décodage compte dans un quota : définissez `maxDecodesPerMinute` |

### Serveur

```ts
android: {
  packageName: 'com.example.app',
  certificateSha256Digests: ['AB:CD:…'],
  playIntegrity: {
    responseKeys: { decryptionKey: '…', verificationKey: '…' },
    // ou : googleApi: { serviceAccount: process.env.GOOGLE_SERVICE_ACCOUNT_JSON! },
    hardwareKey: {}, // recommandé : la clé d'appareil doit résider dans du matériel sécurisé
  },
},
```

| Option | Par défaut | Notes |
| --- | --- | --- |
| `appRecognition` | `['PLAY_RECOGNIZED']` | Ajoutez `'UNRECOGNIZED_VERSION'` pour les builds de test installés hors Play Store (serveurs de développement) |
| `deviceIntegrity` | `['MEETS_DEVICE_INTEGRITY']` | `['MEETS_STRONG_INTEGRITY']` est plus strict ; `MEETS_BASIC_INTEGRITY` admet les appareils rootés |
| `requireLicensed` | `false` | Exiger l'installation depuis Play |
| `playProtect` | non défini | Ex. `['NO_ISSUES', 'NO_DATA']` ; nécessite l'activation de la réponse Play Protect |
| `hardwareKey` | non défini | `{}` pour exiger la chaîne de certificats matérielle de la clé (client : `attestKey = true`) |
| `reattestAfterSeconds` | 30 jours | Durée pendant laquelle une clé renouvelle ses jetons avant un nouveau verdict ; chaque verdict consomme du quota |
| `checkVerdict` | non défini | Politique supplémentaire, ex. sur `appAccessRiskVerdict` |

:::tip[Pourquoi hardwareKey]
Play Integrity prouve l'application et l'appareil au moment du verdict. Il ne dit rien sur l'endroit où l'application stocke sa clé. Avec `hardwareKey`, l'application envoie aussi la chaîne de certificats de la clé issue du matériel sécurisé, ce qui prouve que la clé ne peut pas être copiée hors de l'appareil et que celui-ci rapporte la même application et un bootloader verrouillé.
:::

### Client

Ajoutez la dépendance, copiez les deux fichiers Kotlin dans votre application (adaptez le nom du package) et créez le client :

```kotlin
// build.gradle.kts
implementation("com.google.android.play:integrity:1.4.0") // ou plus récent
```

```kotlin
// Play Integrity, requêtes classiques, avec chaîne de certificats matérielle (serveur : hardwareKey)
val appCheck = AppCheckClient(
    context,
    "https://api.example.com/app-check",
    attestation = Attestation.PlayIntegrity(ClassicPlayIntegrity(context), attestKey = true),
)

// Requêtes standard (serveur : googleApi)
val integrity = StandardPlayIntegrity(context, cloudProjectNumber = 123456789012L)
val appCheck = AppCheckClient(context, baseUrl, attestation = Attestation.PlayIntegrity(integrity, attestKey = true))
```

## 3b. Attestation de clé

### Serveur

```ts
android: {
  packageName: 'com.example.app',
  certificateSha256Digests: ['AB:CD:…'],
  keyAttestation: {}, // par défaut : TEE ou StrongBox, démarrage verrouillé et vérifié, liste de révocation active
},
```

| Option | Par défaut | Notes |
| --- | --- | --- |
| `bootStates` | `['verified']` | Ajoutez `'self-signed'` avec `selfSignedBootKeys` pour accepter un OS personnalisé tel que GrapheneOS |
| `requireStrongBox` | `false` | Uniquement les clés dans un élément sécurisé StrongBox (client : `strongBox = true`) |
| `requireRemoteProvisioning` | `false` | Uniquement les clés d'attestation RKP ; comble la faille des keyboxes divulguées mais refuse les appareils plus anciens |
| `minPatchLevel` | non défini | Correctif de sécurité le plus ancien accepté, au format `YYYYMM` |
| `reattestAfterSeconds` | 30 jours | Revérifier l'état de démarrage de l'appareil à cette fréquence |
| `revocationList` | Liste de Google | Récupérée environ une fois par jour et mise en cache dans le stockage ; `false` la désactive (déconseillé) |
| `checkAttestation` | non défini | Politique supplémentaire ; son contexte indique si l'appareil utilise des clés d'usine ou RKP |

Pour décider d'activer `requireRemoteProvisioning`, mesurez d'abord : journalisez `context.provisioning` dans `checkAttestation` (en retournant `true`) pendant quelque temps afin de voir combien d'utilisateurs possèdent encore des clés d'usine.

### Client

```kotlin
val appCheck = AppCheckClient(context, "https://api.example.com/app-check", attestation = Attestation.KeyAttestation)
```

Aucune dépendance Play Integrity n'est nécessaire pour ce flux (vous pouvez omettre `PlayIntegrity.kt`).

## 4. Signer les requêtes API

Chaque méthode du client est bloquante (réseau, Keystore ou Play) : appelez-la depuis un thread d'arrière-plan ou un dispatcher, jamais sur le thread principal. Avec OkHttp, un **intercepteur réseau** signe chaque tentative, y compris les nouvelles tentatives et redirections propres à OkHttp :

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

Définissez `Authorization` dans un intercepteur applicatif ou un `Authenticator`, afin qu'il soit déjà présent lorsque l'intercepteur réseau signe la requête.

Sur une réponse 401 dont le code d'erreur commence par `token_` ou vaut `proof_invalid`, appelez `appCheck.invalidateToken()` et réessayez une seule fois.

## Ce que le client fait pour vous

- Génère une clé P-256 dans l'Android Keystore (StrongBox si demandé), liée au défi lorsque le flux nécessite une chaîne de certificats.
- Demande le verdict Play Integrity sur `hash(défi + clé publique)`, afin que le verdict soit lié à cette clé.
- Stocke le `keyId` renvoyé par le serveur, renouvelle les jetons avec `android/assert` (une signature, sans quota), et s'atteste de nouveau sur `unknown_key` ou `reattestation_required`.
- Réessaie les erreurs transitoires (réseau, 429, 5xx) avec une courte temporisation.

## Émulateurs

Les émulateurs ne peuvent passer aucun des deux flux. Donnez aux builds de débogage un [jeton de débogage](/app-check-lib/fr/guide/testing/#jetons-de-débogage) :

```kotlin
val debugToken = if (BuildConfig.DEBUG) BuildConfig.APP_CHECK_DEBUG_TOKEN.ifEmpty { null } else null
val appCheck = AppCheckClient(context, "https://dev.example.com/app-check", debugToken)
```

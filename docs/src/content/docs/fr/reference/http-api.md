---
title: "Protocole HTTP"
description: "Format des échanges pour les routes d'échange, les réponses de jetons et les signatures de preuve de requête afin d'implémenter un client dans un autre langage ou framework."
---

Ce qu'envoient les clients de référence, pour écrire un client dans un autre langage ou framework (Flutter, React Native, Kotlin Multiplatform…). Le travail côté appareil — générer les clés et communiquer avec App Attest ou Play Integrity — doit être réalisé en natif. Tout le reste est du simple HTTPS et JSON.

Les clients de référence constituent la version exécutable de cette page : [Swift](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/ios/AppCheckClient.swift), [Kotlin](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/android/AppCheckClient.kt).

## Conventions

- Chaque route d'échange est `POST <base>/<route>` avec un corps objet JSON, où `<base>` est le préfixe sur lequel votre backend les monte (ex. `https://api.example.com/app-check`).
- Les valeurs binaires sont encodées en **base64** (standard ou URL-safe, remplissage optionnel).
- Un succès retourne `200` avec un corps JSON. Un échec retourne un statut 4xx ou 5xx avec `{ "error": { "code": "…", "message": "…" } }` : voir les [codes d'erreur](/app-check-lib/fr/reference/errors/).
- Un défi (`challenge`) est **opaque** : utilisez la chaîne exactement telle qu'elle a été reçue. Lorsqu'un élément est « signé sur le défi », cela signifie sur ses octets UTF-8.

## Réponses de jeton

Chaque route qui émet un jeton répond :

```json
{ "token": "eyJ…", "expiresIn": 3600, "expiresAt": 1765432100, "keyId": "…" }
```

| Champ | Signification |
| --- | --- |
| `token` | À envoyer dans `X-App-Check` sur les requêtes API |
| `expiresIn` | Secondes avant expiration. Renouvelez quelques minutes avant |
| `expiresAt` | Secondes Unix. **Horloge serveur = `expiresAt - expiresIn`** : utilisez-la pour les horodatages de preuve |
| `keyId` | Attestations Android uniquement : l'identifiant de la clé d'appareil pour les appels `android/assert` ultérieurs |

## `challenge`

Requête : `{}`. Réponse : `{ "challenge": "…", "expiresIn": 300 }`. Obtenez-en un nouveau avant chaque attestation ou renouvellement ; chacun n'est accepté qu'une seule fois.

## iOS

### `ios/attest`

```json
{ "keyId": "<issu de generateKey>", "challenge": "<défi>", "attestation": "<base64>" }
```

`attestation` est le résultat de `DCAppAttestService.attestKey(keyId, clientDataHash: SHA256(challenge))`.

### `ios/assert`

```json
{ "keyId": "<keyId attesté>", "challenge": "<nouveau défi>", "assertion": "<base64>" }
```

`assertion` est `generateAssertion(keyId, clientDataHash: SHA256(challenge))`. Sur `unknown_key` ou `reattestation_required`, générez et attestez une nouvelle clé.

## Android

### `android/play-integrity`

```json
{
  "challenge": "<défi>",
  "integrityToken": "<jeton Play Integrity>",
  "publicKey": "<base64 SubjectPublicKeyInfo de la clé d'appareil P-256>",
  "signature": "<signature ECDSA-SHA256 en base64 du défi par la clé d'appareil>",
  "certificateChain": ["<DER en base64, feuille en premier>", "…"],
  "packageName": "com.example.app"
}
```

- Demandez le jeton d'intégrité avec le nonce (classique) ou le hachage de requête (standard) défini à
  `base64url(SHA-256("app-check:play-integrity:v1\n" + challenge + "\n" ‖ publicKey))`, sans remplissage, où `publicKey` correspond aux octets SubjectPublicKeyInfo. La bibliothèque l'exporte sous le nom `playIntegrityRequestHash(challenge, publicKey)`.
- `certificateChain` est requis avec `hardwareKey` : créez la clé avec `setAttestationChallenge(challenge en UTF-8)` et envoyez `KeyStore.getCertificateChain(alias)`.
- `packageName` est facultatif ; il est nécessaire avec `googleApi` lorsque le serveur gère plusieurs packages.
- Les signatures peuvent être au format DER (comme produit par `java.security.Signature`) ou brut `r ‖ s` (64 octets).

### `android/key-attestation`

```json
{
  "challenge": "<défi>",
  "certificateChain": ["<DER en base64, feuille en premier>", "…"],
  "signature": "<signature ECDSA-SHA256 en base64 du défi par la clé d'appareil>",
  "packageName": "com.example.app"
}
```

La clé doit être une clé EC P-256 générée dans le Keystore avec `setAttestationChallenge(challenge en UTF-8)`.

### `android/assert`

```json
{ "keyId": "<keyId issu de la réponse d'attestation>", "challenge": "<nouveau défi>", "signature": "<base64>" }
```

## `debug`

```json
{ "debugToken": "<l'un des debugTokens du serveur>", "platform": "ios" }
```

Répond `404` lorsque le serveur n'a aucun jeton de débogage configuré.

## Requêtes API

Chaque requête protégée comporte deux en-têtes :

| En-tête | Valeur |
| --- | --- |
| `X-App-Check` | Le jeton |
| `X-App-Check-Proof` | `<timestamp>.<nonce>.<bodyDigest>.<signature>` (inutile avec un jeton de débogage) |

| Partie | Valeur |
| --- | --- |
| `timestamp` | Secondes Unix **selon l'horloge du serveur** (à 60 s près) |
| `nonce` | 16 octets aléatoires, en base64url sans remplissage (16 à 64 caractères acceptés) |
| `bodyDigest` | SHA-256 en base64 ou base64url des octets exacts du corps (de zéro octet en l'absence de corps), tel que signé |
| `signature` | Voir ci-dessous |

Le message signé est constitué de ces lignes jointes par `\n`, sans saut de ligne final :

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

| Ligne | Règle |
| --- | --- |
| `host` | En minuscules, sans point final, port omis s'il vaut 80 ou 443 ; IPv6 entre crochets |
| `METHOD` | En majuscules |
| `path and query` | Exactement tel qu'envoyé, ex. `/api/orders?page=2` ; pas de `?` lorsque la chaîne de requête est vide |
| `authorizationDigest` | SHA-256 en base64url (sans remplissage) de l'en-tête `Authorization` sans espaces ni tabulations en début et fin ; de la chaîne vide s'il est absent |

**Signature :**

- **iOS :** `base64(generateAssertion(keyId, clientDataHash: SHA256(message)))`.
- **Android :** `base64(ECDSA-SHA256(message en UTF-8))` avec la clé d'appareil (DER ou brut `r ‖ s`).

La bibliothèque exporte `createProofMessage` et `proofAuthorizationDigest`, et le vecteur de test dans [`test/proof.test.ts`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/test/proof.test.ts) (repris dans les commentaires des clients) vous permet de vérifier votre implémentation octet par octet.

## Checklist de comportement client

- Conservez ensemble un jeton et la clé à laquelle il est lié ; ne signez jamais avec une clé à laquelle le jeton n'est pas lié.
- Renouvelez quelques minutes avant `expiresAt` ; partagez un seul renouvellement entre les requêtes concurrentes.
- Sur un `401` avec `token_*` ou `proof_invalid` : supprimez le jeton, obtenez-en un nouveau, signez de nouveau la requête et réessayez **une seule fois**.
- Sur `unknown_key` ou `reattestation_required` : supprimez la clé, générez-en et attestez-en une nouvelle.
- Sur `invalid_challenge` : récupérez un nouveau défi.
- Sur `429`, `503` (`provider_unavailable`) ou les erreurs réseau : temporisez en respectant `Retry-After`.
- Signez chaque tentative à nouveau (nouvelles tentatives et redirections incluses) : avec `oneTimeProofs`, une preuve renvoyée est refusée.

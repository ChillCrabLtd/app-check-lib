---
title: "Application iOS"
description: "Activez Apple App Attest et intégrez le client de référence Swift dans votre application iOS."
---

Sur iOS, la bibliothèque utilise **App Attest**. Le dépôt fournit un client de référence, [`AppCheckClient.swift`](https://github.com/ChillCrabLtd/app-check-lib/blob/main/examples/ios/AppCheckClient.swift) : un seul fichier, iOS 15+, sans rien en dehors du SDK. Copiez-le dans votre application.

## 1. Activer App Attest

1. Dans le portail Apple Developer, ouvrez votre App ID et activez la capacité **App Attest**.
2. Dans Xcode, ajoutez la capacité **App Attest** à la cible de votre application. Xcode ajoute le droit `com.apple.developer.devicecheck.appattest-environment`.
3. Notez votre **Team ID** (le préfixe d'App ID de 10 caractères) et votre **bundle ID**.

## 2. Configurer le serveur

```ts
ios: {
  teamId: 'ABCDE12345',
  bundleId: 'com.example.app', // ou une liste, ex. l'application et ses extensions
}
```

| Option | Par défaut | Quand la modifier |
| --- | --- | --- |
| `allowDevelopment` | `false` | `true` sur les serveurs de développement, pour les builds lancés depuis Xcode (environnement de développement App Attest) |
| `keyTtlSeconds` | 90 jours | Une clé inutilisée pendant cette durée est oubliée ; l'application en atteste alors une nouvelle |
| `reattestAfterSeconds` | non défini | Forcer périodiquement une nouvelle attestation (ex. 180 jours) |
| `allowedValidationCategories` | non défini | N'accepter que les builds App Store (4), TestFlight (2), développement (3) ou ad hoc/entreprise (5) |
| `checkAttestation` | non défini | Politique supplémentaire sur les nouvelles clés, comme la métrique de fraude Apple issue du reçu |

## 3. Utiliser le client

```swift
let appCheck = AppCheckClient(baseURL: URL(string: "https://api.example.com/app-check")!)

var request = URLRequest(url: URL(string: "https://api.example.com/api/orders?page=2")!)
request.httpMethod = "POST"
request.httpBody = try JSONEncoder().encode(order)
request.setValue("Bearer \(sessionToken)", forHTTPHeaderField: "Authorization") // à définir avant de signer
request = try await appCheck.authorized(request) // ajoute X-App-Check et X-App-Check-Proof
let (data, response) = try await URLSession.shared.data(for: request)
```

`authorized(_:)` récupère un jeton lorsque c'est nécessaire (en s'attestant la première fois, puis en renouvelant avec une assertion) et signe exactement cette requête. Définissez le corps et l'en-tête `Authorization` **avant** de l'appeler : les deux sont signés.

### Gérer une erreur 401

```swift
// errorCode(from:) vous appartient : il décode { "error": { "code": "…" } } depuis le corps.
if let http = response as? HTTPURLResponse, http.statusCode == 401,
   let code = errorCode(from: data), code.hasPrefix("token_") || code == "proof_invalid" {
    await appCheck.invalidateToken()
    // appelez authorized à nouveau (une nouvelle preuve à chaque tentative) et réessayez une fois
}
```

`proof_invalid` peut survenir si l'horloge de l'appareil a sauté depuis le dernier renouvellement : un nouveau jeton la resynchronise. Réessayez **une seule fois** ; un second échec est un vrai rejet.

## Ce que le client fait pour vous

```mermaid
flowchart TD
    A["Requête authorized"] --> B{"Jeton encore frais ?"}
    B -- oui --> S["Signer la requête avec la clé"]
    B -- non --> C{"Clé enregistrée ?"}
    C -- oui --> D["ios/assert : signer un défi"]
    C -- non --> E["generateKey + attestKey avec Apple"]
    E --> F["ios/attest"]
    D -- "unknown_key / reattestation_required" --> E
    D --> S
    F --> S
```

- **Concurrence :** les requêtes simultanées partagent un seul renouvellement ; une requête n'est jamais signée avec une clé à laquelle son jeton n'est pas lié.
- **Réponses perdues :** une clé ne peut être attestée qu'une seule fois. Si la réponse à `ios/attest` est perdue, le client réessaie avec la même attestation, puis bascule sur un renouvellement avec la clé.
- **Indisponibilité d'Apple :** sur `DCError.serverUnavailable`, il conserve la clé et réessaie plus tard, au lieu d'en créer une nouvelle (ce qui coûterait un appel supplémentaire à Apple).
- **Horloge :** les horodatages des preuves utilisent l'horloge du serveur, déduite de `expiresAt - expiresIn` dans chaque réponse de jeton.

## Simulateur et CI

Le Simulateur ne peut pas utiliser App Attest. Donnez aux builds de débogage un [jeton de débogage](/app-check-lib/fr/guide/testing/#jetons-de-débogage) :

```swift
#if DEBUG
let provider: AppCheckClient.Provider =
  ProcessInfo.processInfo.environment["APP_CHECK_DEBUG_TOKEN"].map { .debug(token: $0) } ?? .appAttest
#else
let provider: AppCheckClient.Provider = .appAttest
#endif
let appCheck = AppCheckClient(baseURL: baseURL, provider: provider)
```

Ne compilez jamais un jeton de débogage dans un build de production.

## Builds et environnements

| Build | Environnement App Attest | Réglage serveur |
| --- | --- | --- |
| Lancé depuis Xcode | development | `allowDevelopment: true` (serveur de développement uniquement) |
| TestFlight | production | configuration de production |
| App Store | production | configuration de production |
| Simulateur | non disponible | jeton de débogage |

Les jetons issus de clés de développement sont refusés par les serveurs sans `allowDevelopment`, même s'ils partagent un secret.

## Déploiement progressif

Apple recommande d'introduire App Attest progressivement, car un pic important de nouvelles clés peut être limité. Commencez en [mode journalisation seule](/app-check-lib/fr/guide/production/#déployer-en-mode-journalisation-seule) : les utilisateurs obtiennent leurs clés sur quelques jours sans que rien ne soit encore bloqué.

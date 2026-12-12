---
title: "Mise en production"
description: "Déployez l'attestation d'application en toute sécurité en mode journalisation seule, vérifiez la checklist de production et surveillez les signaux clés."
---

Activer l'attestation d'application devant une API existante est un déploiement progressif, pas un simple interrupteur : les anciennes versions sans le client, les appareils incapables de s'attester et les erreurs de configuration n'apparaissent qu'avec du trafic réel. La bibliothèque propose un **mode journalisation seule** précisément pour cela.

## Déployer en mode journalisation seule

```mermaid
flowchart LR
    A["1. Publier le client<br/>dans une nouvelle version"] --> B["2. Serveur : enforce: false<br/>(journalisation seule)"]
    B --> C["3. Observer onEvent<br/>quelles versions et appareils échouent"]
    C --> D["4. Appliquer d'abord<br/>sur les routes sensibles"]
    D --> E["5. enforce: true<br/>partout"]
```

Avec `enforce: false`, une requête qui échoue à `check` ou `checkRequest` n'est **pas** rejetée : elle est signalée via `onEvent` (avec `enforced: false`) et poursuit avec `{ verified: false }`, sans `caller`. Les routes d'échange ne sont jamais assouplies : un appareil qui échoue à l'attestation n'obtient de toute façon aucun jeton.

```ts
createAppCheck({ /* … */ enforce: false });

const result = await appCheck.check(input);
if (result.verified) {
  // result.caller est fiable
} else {
  // laisser passer comme avant app check, mais sans accorder de privilège :
  // aucune récompense, aucune identité de limitation de débit issue du jeton
}
```

Les routes qui octroient quelque chose peuvent exiger la vérification même lorsque le reste est en journalisation seule :

```ts
await appCheck.check(input, { enforce: true }); // lève une erreur en cas d'échec, quelle que soit la configuration
```

Une fois que les journaux montrent que les versions actuelles de l'application passent, définissez `enforce: true` (la valeur par défaut) et imposez la mise à jour aux versions dépourvues du client.

## Checklist de production

- [ ] `APP_CHECK_SECRET` est aléatoire et différent entre développement et production.
- [ ] Aucun `allowDevelopment`, `debugTokens`, empreinte de keystore de débogage, `UNRECOGNIZED_VERSION` ni `allowTestResponses` en production.
- [ ] `certificateSha256Digests` contient la **clé de signature d'application** issue de Play Console.
- [ ] Plusieurs instances partagent un même stockage, et son opération `add` est atomique.
- [ ] Limitations de débit : par IP sur `/app-check/*`, par `caller.deviceId` sur l'API.
- [ ] `oneTimeProofs` (nécessite un stockage partagé), ou des clés d'idempotence sur les opérations non idempotentes : sinon une requête capturée peut être renvoyée dans la fenêtre `proofMaxAgeSeconds` (60 s).
- [ ] `proofHosts` liste vos noms d'hôte publics d'API sur chaque service qui vérifie les jetons.
- [ ] `onEvent` journalise les rejets et déclenche des alertes sur les `warning` ; `exposeErrorDetails` est désactivé.
- [ ] `enforce` est activé (valeur par défaut) dès que le mode journalisation seule confirme que les versions courantes passent.
- [ ] Android avec Play Integrity : `hardwareKey` est activé (client : `attestKey = true`).
- [ ] Android : le volume quotidien d'attestations Play Integrity respecte le quota de l'application. Avec `googleApi`, `maxDecodesPerMinute` plafonne les décodages.
- [ ] Attestation de clé Android : la liste de révocation reste à jour ; configurez une alerte sur son avertissement d'obsolescence.

## Supervision

Surveillez ces signaux dans vos journaux ou métriques (tous issus de `onEvent`) :

| Signal | Ce que cela peut signifier |
| --- | --- |
| Hausse de `attestation_rejected` sur une plateforme | Un changement de configuration, une nouvelle version d'OS ou une attaque : consultez `reason` |
| Nombreux `unknown_key` / `reattestation_required` | Clés qui expirent (`keyTtlSeconds`, `reattestAfterSeconds`) ou stockage ayant perdu des données |
| `provider_unavailable` | Apple, Google ou la liste de révocation injoignable ; les clients temporisent |
| `internal_error`, `misconfigured` | Un bug ou un problème de configuration de votre côté |
| `warning` sur un échange | Ex. la liste de révocation Android n'a pas pu être rafraîchie depuis plusieurs jours |
| Beaucoup de requêtes par `caller.deviceId` | Un appareil à l'origine d'abus : une limitation de débit par appareil l'arrête |

## Révoquer un appareil

L'enregistrement d'une clé d'appareil est stocké sous son `deviceId`. Le supprimer empêche cette clé de renouveler ses jetons :

```ts
await store.delete(caller.deviceId); // ex. "ios:…" ou "android:…"
```

Les jetons déjà émis restent valides jusqu'à leur expiration (une heure par défaut), et l'application peut attester une nouvelle clé, qui recevra un nouveau `deviceId`. Pour exclure définitivement quelqu'un, bloquez son **compte**, pas son identifiant d'appareil.

## Valeurs par défaut à connaître

| Option | Par défaut | Signification |
| --- | --- | --- |
| `tokenTtlSeconds` | 3600 | Durée de vie d'un jeton |
| `challengeTtlSeconds` | 300 | Durée de vie d'un défi |
| `proofMaxAgeSeconds` | 60 | Écart maximal autorisé entre l'horodatage d'une preuve et l'horloge du serveur |
| `clockSkewSeconds` | 60 | Tolérance sur les horodatages de certificats et de jetons |
| `oneTimeChallenges` | `true` avec un stockage | Un défi n'est accepté qu'une seule fois |
| `oneTimeProofs` | `false` | Refuser un renvoi exact d'une requête dans la fenêtre de preuve |
| `ios.keyTtlSeconds` | 90 jours | Les clés iOS inutilisées sont oubliées |
| `android.*.reattestAfterSeconds` | 30 jours | Les clés Android s'attestent de nouveau |

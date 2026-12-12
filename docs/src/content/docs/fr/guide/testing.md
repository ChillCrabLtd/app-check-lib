---
title: "Développement et tests"
description: "Configurez un serveur de développement dédié, utilisez des jetons de débogage pour les simulateurs, émulateurs et la CI, et résolvez les erreurs courantes."
---

Les vérifications de production sont strictes à dessein : les builds lancés depuis Xcode, les APK installés manuellement, les simulateurs et les émulateurs y échouent tous. Faites tourner un **serveur de développement dédié** avec des réglages assouplis ; n'assouplissez jamais la production.

## Quel build a besoin de quoi

| Build | iOS | Android |
| --- | --- | --- |
| Simulateur, émulateur, CI | jeton de débogage | jeton de débogage |
| Lancé depuis Xcode sur un appareil | `ios.allowDevelopment: true` | s/o |
| Build de débogage sur un appareil (Android Studio) | s/o | SHA-256 du keystore de débogage dans `certificateSha256Digests` ; avec Play Integrity, également `appRecognition: ['PLAY_RECOGNIZED', 'UNRECOGNIZED_VERSION']` |
| Réponses de test Play Console | s/o | `playIntegrity.allowTestResponses: true` |
| TestFlight, test interne Play | configuration de production | configuration de production (clé de signature d'application issue de Play Console) |

Une configuration de serveur de développement, telle que construite dans les exemples :

```ts
const development = process.env.NODE_ENV !== 'production';

createAppCheck({
  secret: process.env.APP_CHECK_SECRET!, // un secret différent de celui de la production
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
  exposeErrorDetails: development, // la raison précise dans les réponses d'erreur
});
```

## Jetons de débogage

Un jeton de débogage est un secret (au moins 32 caractères, un UUID convient) qu'un build échange contre un jeton sans s'attester. Quiconque le détient peut entrer, donc :

- définissez `debugTokens` **uniquement sur les serveurs de développement** ;
- attribuez-en un par développeur ou tâche CI, afin de pouvoir en révoquer un isolément ;
- excluez-les des builds de production (`#if DEBUG` sur iOS, `BuildConfig.DEBUG` sur Android).

```bash
uuidgen   # un par développeur ou tâche CI
```

```ts
debugTokens: ['3f1c…-developer-alice', '9a7e…-ci'],
```

Les jetons de débogage portent `debug: true` et ne nécessitent pas de preuve de requête. Un serveur **sans** `debugTokens` les refuse, même s'il partage le même secret, et répond `404` sur la route `debug`.

## Essayer le protocole à la main

Avec un jeton de débogage, vous pouvez appeler le backend avec `curl` :

```bash
# 1. Échanger le jeton de débogage contre un jeton app check
curl -s -X POST http://localhost:3000/app-check/debug \
  -H 'content-type: application/json' \
  -d '{"debugToken":"<l-un-des-debugTokens>","platform":"ios"}'
# → {"token":"eyJ…","expiresIn":3600,"expiresAt":1765…}

# 2. Appeler l'API avec ce jeton (les jetons de débogage n'ont pas besoin de preuve)
curl -s http://localhost:3000/api/hello -H 'x-app-check: eyJ…'
```

## Tester votre backend

Dans les tests automatisés, un jeton de débogage est le moyen le plus simple d'obtenir un appelant valide. `MemoryStore` accepte une horloge, tout comme le service (`now`), ce qui permet de tester les expirations sans attendre :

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
clock += 3601 * 1000; // le jeton a maintenant expiré
```

## Dépannage

Activez `exposeErrorDetails` sur le serveur de développement, ou journalisez `event.reason` dans `onEvent` : la raison indique exactement quelle vérification a échoué. La page [Codes d'erreur](/app-check-lib/fr/reference/errors/) liste la signification de chaque code et l'action attendue du client.

| Symptôme | Cause probable |
| --- | --- |
| iOS `attestation_rejected`, « development-environment keys are not accepted » | Un build lancé depuis Xcode vers un serveur sans `allowDevelopment` |
| iOS `attestation_rejected`, « attestation is for a different app » | Mauvais `teamId` ou `bundleId` |
| Android « app signing certificate is not accepted » | Le SHA-256 de la clé d'importation ou de la clé de débogage au lieu de la clé de signature d'application |
| Android « app recognition verdict UNRECOGNIZED_VERSION is not accepted » | Un build installé hors Play Store : ajoutez `'UNRECOGNIZED_VERSION'` sur le serveur de développement |
| Android « verdict is a Play Console test response » | `allowTestResponses` sur le serveur de développement uniquement |
| Android « verified boot state is unverified » / « bootloader is unlocked » | Un appareil de test déverrouillé : utilisez un appareil verrouillé ou un jeton de débogage |
| `proof_invalid`, « proof signature is invalid » | L'hôte diffère (définissez `proofHosts`), le chemin ou la chaîne de requête a été réécrit, ou `Authorization` a changé après la signature |
| `proof_invalid`, « request body does not match the signed digest » | Un middleware a parsé puis resérialisé le corps avant la vérification |
| `proof_invalid`, « proof timestamp is outside the accepted window » | L'horloge de l'appareil est fortement décalée et aucun renouvellement de jeton n'a eu lieu depuis ; les clients resynchronisent au renouvellement |
| `misconfigured` au démarrage | Lisez le message d'erreur : il nomme l'option concernée |

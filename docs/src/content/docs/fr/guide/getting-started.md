---
title: "Démarrage rapide"
description: "Mettez en place un backend @chillcrab/app-check fonctionnel en quelques minutes et découvrez la structure d'une intégration complète."
---

Cette page permet de faire tourner un backend fonctionnel en quelques minutes et montre la structure d'une intégration complète. Les pages suivantes détaillent chaque partie.

## Ce dont vous avez besoin

- **Node.js 26.14.0 ou ultérieur**, ou **Cloudflare Workers**. La bibliothèque n'a aucune dépendance d'exécution.
- Pour iOS : un compte Apple Developer et la capacité **App Attest** activée sur votre App ID.
- Pour Android : le **nom du package** de l'application et le SHA-256 de sa **clé de signature d'application** (Play Console → Tester et publier → Intégrité de l'application → Signature d'application). Pour Play Integrity, l'API activée dans Play Console.

## Installation

```bash
npm install @chillcrab/app-check
```

```ts
import { MemoryStore, createAppCheck } from '@chillcrab/app-check'; // ou require(...)
```

## L'intégration en un coup d'œil

```mermaid
flowchart TB
    subgraph App["Votre app (iOS / Android)"]
        Client["AppCheckClient<br/>(client de référence, copié dans l'app)"]
    end
    subgraph Backend["Votre backend"]
        Exchanges["POST /app-check/*<br/>appCheck.handle / fetch"]
        Check["Middleware sur les routes API<br/>appCheck.check / checkRequest"]
        API["Vos gestionnaires API<br/>(caller.deviceId, caller.platform)"]
        Store[("Stockage<br/>clés d'appareil, défis utilisés")]
    end
    Client -- "challenge, attest, renouvellement" --> Exchanges
    Exchanges --- Store
    Client -- "X-App-Check + X-App-Check-Proof" --> Check
    Check --> API
```

Il y a quatre éléments à mettre en place :

1. **Configurer** le service une seule fois avec `createAppCheck(...)` : votre secret, un stockage, et les sections `ios` et `android`. [Backend →](/app-check-lib/fr/guide/backend/)
2. **Monter les routes d'échange** sous `/app-check/` : c'est là que l'application récupère défis et jetons. Un seul appel les gère toutes.
3. **Vérifier chaque requête API** dans un middleware, avant l'exécution de vos gestionnaires. En cas de succès, vous recevez le `caller` vérifié.
4. **Ajouter le client** dans vos applications. Le dépôt fournit des clients de référence pour [iOS](/app-check-lib/fr/guide/ios/) (Swift) et [Android](/app-check-lib/fr/guide/android/) (Kotlin) à copier dans l'application.

## Backend minimal

```ts
import { createServer, type ServerResponse } from 'node:http';
import { AppCheckError, MemoryStore, createAppCheck, type AppCheckHttpResult } from '@chillcrab/app-check';

const appCheck = createAppCheck({
  secret: process.env.APP_CHECK_SECRET!, // aléatoire, au moins 32 caractères
  store: new MemoryStore(), // un seul processus uniquement ; voir « Backend » pour Redis ou SQL
  ios: { teamId: 'ABCDE12345', bundleId: 'com.example.app' },
  android: {
    packageName: 'com.example.app',
    certificateSha256Digests: ['AB:CD:…'], // clé de signature d'application, depuis Play Console
    playIntegrity: {
      responseKeys: { decryptionKey: process.env.PI_DECRYPTION_KEY!, verificationKey: process.env.PI_VERIFICATION_KEY! },
      hardwareKey: {}, // recommandé : la clé d'appareil doit résider dans du matériel sécurisé
    },
  },
});

createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', 'http://localhost');
  try {
    // Non borné et lu d'avance pour rester concis : l'exemple de backend plafonne les tailles
    // et ne lit le corps qu'une fois la signature de la preuve validée.
    const body = Buffer.concat(await req.toArray());

    // 1. Échanges : challenge, ios/attest, ios/assert, android/..., debug.
    if (url.pathname.startsWith('/app-check/')) {
      if (req.method !== 'POST') throw new AppCheckError('method_not_allowed');
      return send(res, await appCheck.handle(url.pathname.slice('/app-check/'.length), parseJson(body)));
    }

    // 2. Tout le reste : un jeton valide et une preuve de requête sont requis.
    const result = await appCheck.check({
      token: req.headers['x-app-check'] as string | undefined,
      proof: req.headers['x-app-check-proof'] as string | undefined,
      host: req.headers.host,
      method: req.method ?? 'GET',
      path: url.pathname + url.search,
      authorization: req.headers.authorization,
      body,
    });
    if (!result.verified) throw result.error; // uniquement en mode journalisation seule ; voir « Mise en production »
    return send(res, { status: 200, headers: {}, body: { hello: result.caller.deviceId } });
  } catch (error) {
    return send(res, appCheck.errorResult(error)); // 4xx/5xx avec { error: { code, message } }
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

L'[exemple de backend](https://github.com/ChillCrabLtd/app-check-lib/tree/main/examples/backend) est la version prête pour la production de ce fichier, et la page [Backend](/app-check-lib/fr/guide/backend/) montre Express, Hono et Cloudflare Workers.

## Lancer le backend d'exemple

Le dépôt inclut un backend complet que vous pouvez exécuter en local :

```bash
git clone https://github.com/ChillCrabLtd/app-check-lib.git
cd app-check-lib && bun install
cp examples/backend/.env.example examples/backend/.env   # puis complétez-le
bun run example:backend
```

Il sert les routes d'échange sous `/app-check/` et une petite API protégée sous `/api/`. Faites pointer le client de référence iOS ou Android vers ce serveur, ou utilisez un [jeton de débogage](/app-check-lib/fr/guide/testing/#jetons-de-débogage) depuis un simulateur.

## Prochaines étapes

| Vous souhaitez… | Lire |
| --- | --- |
| Comprendre les mécanismes avant tout | [Comment ça marche](/app-check-lib/fr/guide/how-it-works/) |
| Configurer correctement le serveur (stockage, frameworks, plusieurs instances) | [Backend](/app-check-lib/fr/guide/backend/) |
| Ajouter App Attest à l'application iOS | [Application iOS](/app-check-lib/fr/guide/ios/) |
| Choisir et configurer Play Integrity ou l'attestation de clé | [Application Android](/app-check-lib/fr/guide/android/) |
| Tester sur simulateurs, émulateurs et builds de débogage | [Développement et tests](/app-check-lib/fr/guide/testing/) |
| Déployer sans casser les anciennes versions de l'application | [Mise en production](/app-check-lib/fr/guide/production/) |
| Écrire un client dans un autre langage (Flutter, React Native…) | [Protocole HTTP](/app-check-lib/fr/reference/http-api/) |
| Laisser un agent de codage IA réaliser l'intégration | [Skill pour agents IA](/app-check-lib/fr/guide/ai-agents/) |

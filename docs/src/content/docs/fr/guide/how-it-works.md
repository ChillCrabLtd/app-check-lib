---
title: "Comment ça marche"
description: "Comment Apple App Attest, Google Play Integrity et l'attestation de clé Android prouvent que les requêtes proviennent de votre véritable application mobile sur un appareil réel."
---

Cette page explique, sans présupposer de connaissances en sécurité, comment votre backend peut distinguer votre véritable application de tout le reste de ce qui l'appelle. Elle présente les trois technologies sur lesquelles repose la bibliothèque — Apple App Attest, Google Play Integrity et l'attestation de clé Android — ainsi que la manière dont la bibliothèque les transforme en une vérification sur chaque requête API.

## Le problème

Votre application mobile communique avec votre API sur Internet. N'importe qui d'autre peut en faire autant :

- un script qui rejoue des requêtes copiées depuis le trafic réseau de l'application ;
- une copie modifiée de votre application, reconditionnée avec des triches ou des publicités ;
- une ferme de bots exécutant votre application sur des émulateurs ;
- quelqu'un qui a extrait la clé API du binaire de votre application.

Une clé API ou un « secret » caché dans l'application n'empêche rien de tout cela. Tout ce qui est livré dans l'application peut être extrait, puis utilisé depuis n'importe où.

Ce que vous voulez, c'est que la requête elle-même prouve : **« Je proviens de l'application légitime, publiée par vous, exécutée sur un appareil réel et non modifié. »**

## L'idée : laisser le matériel du téléphone se porter garant

Les téléphones modernes disposent d'une petite puce isolée, ou d'une zone isolée de la puce principale, que même le système d'exploitation du téléphone ne peut pas lire :

- la **Secure Enclave** sur les iPhone et iPad ;
- le **TEE** (Trusted Execution Environment) ou un élément sécurisé **StrongBox** sur Android.

Ce composant peut créer une clé cryptographique dont la partie privée ne quitte jamais la puce. Les applications peuvent lui demander de signer des données, mais personne ne peut copier la clé hors de la puce, pas même quelqu'un qui contrôle totalement le téléphone.

Le deuxième ingrédient est un tiers de confiance, Apple ou Google, qui a vérifié la puce et l'application et accepte de l'affirmer dans une déclaration signée. Cette déclaration signée est une **attestation**.

:::tip[Une analogie]
Pensez à un notaire. La puce du téléphone est une personne dotée d'une empreinte digitale impossible à falsifier (la clé). Apple ou Google joue le rôle du notaire qui vérifie l'identité de cette personne une fois et tamponne un document : « cette empreinte appartient à la vraie application X sur un appareil authentique ». Dès lors, une empreinte fraîche apposée sur chaque lettre (une signature sur chaque requête) suffit à savoir qui l'a écrite.
:::

## Apple App Attest (iOS)

App Attest fait partie du framework DeviceCheck d'Apple.

```mermaid
sequenceDiagram
    autonumber
    participant App as Votre app iOS
    participant SE as Secure Enclave
    participant Apple as Serveurs Apple
    participant API as Votre backend
    App->>SE: Créer une nouvelle clé
    App->>API: Demander un défi
    API-->>App: défi (aléatoire, expire en 5 minutes)
    App->>Apple: Attester cette clé pour ce défi
    Apple->>SE: Vérifier l'appareil et l'application
    Apple-->>App: Attestation : chaîne de certificats signée par Apple
    App->>API: keyId + challenge + attestation
    API->>API: Vérifier la signature Apple, l'App ID et le défi
    API-->>App: Jeton
```

**Ce que prouve l'attestation d'Apple :**

- La clé réside dans la Secure Enclave d'un **véritable appareil Apple**.
- La clé a été créée par **votre application** : Apple y inscrit votre App ID (`<Team ID>.<bundle ID>`). Une application re-signée ou modifiée aura une identité différente, ou aucune attestation valide.
- Elle est **fraîche** : elle inclut un hachage du défi que votre serveur vient d'émettre, ce qui empêche de rejouer une ancienne attestation.

**Par la suite**, l'application ne recontacte plus Apple. Elle signe des données avec la même clé (des « assertions »), et chaque signature embarque un compteur qui ne fait qu'augmenter, empêchant de renvoyer une ancienne signature.

Apple maintient deux environnements. Les builds lancés depuis Xcode s'attestent dans l'environnement **development**, tandis que les builds App Store, TestFlight et ad hoc s'attestent en **production**. La bibliothèque refuse les clés de développement, sauf si vous les autorisez (`ios.allowDevelopment`).

:::note[Ce qu'App Attest ne peut pas faire]
Il prouve quelle application et quel appareil sont utilisés. Il ne prouve pas que l'application s'exécute sans interférence à l'instant T : sur un appareil jailbreaké, un attaquant peut toujours piloter votre véritable application (par exemple avec un outil de hooking) et lui faire signer ce qu'il veut. Des limitations de débit par appareil et des vérifications dans votre logique métier restent indispensables.
:::

## Google Play Integrity (Android)

Play Integrity est un service de Google Play. L'application demande à Google Play sur l'appareil un **verdict d'intégrité** : un jeton signé et chiffré par Google qui décrit l'application et l'appareil.

```mermaid
sequenceDiagram
    autonumber
    participant App as Votre app Android
    participant KS as Android Keystore
    participant Play as Google Play
    participant API as Votre backend
    App->>API: Demander un défi
    API-->>App: défi
    App->>KS: Créer une clé d'appareil
    App->>Play: Demander un verdict pour hash(défi + clé d'appareil)
    Play-->>App: Jeton d'intégrité (signé et chiffré par Google)
    App->>API: challenge + jeton + clé publique + signature
    API->>API: Déchiffrer et vérifier le verdict, le hachage et la signature
    API-->>App: Jeton + keyId
```

**Ce que contient le verdict :**

| Champ du verdict | Signification | Politique par défaut |
| --- | --- | --- |
| `appRecognitionVerdict` | `PLAY_RECOGNIZED` : le binaire exact distribué par Google Play. `UNRECOGNIZED_VERSION` : votre package et votre certificat, mais un build inconnu de Play | `PLAY_RECOGNIZED` uniquement |
| Certificat de signature de l'app | Le SHA-256 de la clé ayant signé l'application | Doit être la vôtre |
| `deviceRecognitionVerdict` | `MEETS_DEVICE_INTEGRITY` : un appareil Android authentique certifié Play. `MEETS_STRONG_INTEGRITY` : ajoute l'intégrité matérielle du démarrage et un correctif de sécurité récent. `MEETS_BASIC_INTEGRITY` : peut être rooté ou déverrouillé | `MEETS_DEVICE_INTEGRITY` |
| `appLicensingVerdict` | Installée ou achetée depuis Google Play | Non requis |
| Hachage ou nonce de requête | L'objet pour lequel l'app a demandé le verdict | Doit correspondre à ce défi et à cette clé d'appareil |

La bibliothèque lie le verdict **à la fois** au défi du serveur et à la clé d'appareil de l'application : l'application demande à Play un verdict portant sur `hash(défi + clé publique)`. Un verdict obtenu sur un téléphone ne peut pas être réutilisé pour une clé détenue ailleurs.

**Deux façons de décoder le jeton.** Google chiffre les verdicts. Votre serveur peut déchiffrer lui-même les requêtes *classiques* à l'aide des **clés de réponse** téléchargées depuis Play Console (sans appel à Google). Sinon, l'API `decodeIntegrityToken` de Google décode à la fois les requêtes classiques et *standard*, via un compte de service Google Cloud.

**Quota.** Chaque verdict consomme une requête sur le quota quotidien Play Integrity de l'application (10 000 par défaut). C'est pourquoi l'appareil s'atteste une seule fois puis renouvelle ses jetons avec sa clé, gratuitement.

:::caution[Activez hardwareKey]
Play Integrity se porte garant de l'application et de l'appareil, mais pas de l'endroit où la clé de l'application est stockée. Avec `playIntegrity.hardwareKey`, l'application envoie également le certificat matériel de la clé (voir la section suivante), afin que le serveur sache que la clé ne peut pas être copiée hors de l'appareil. C'est recommandé en production.
:::

## Attestation de clé Android

Les appareils Android équipés de matériel sécurisé peuvent prouver des propriétés d'une clé grâce à ce **matériel seul**, sans Google Play et sans aucun appel réseau. Cette fonctionnalité existe depuis Android 7 ; le client Android de référence cible le même `minSdk 24`.

Lorsque l'application crée une clé dans l'Android Keystore avec un *attestation challenge*, le TEE ou StrongBox émet une **chaîne de certificats** pour celle-ci :

```mermaid
flowchart LR
    Root["Racine d'attestation<br/>matérielle Google"] --> Inter["AC intermédiaire<br/>(Google ou fabricant)"]
    Inter --> Attest["Clé d'attestation de l'appareil<br/>(usine ou Remote Key Provisioning)"]
    Attest --> Leaf["Clé de votre app<br/>+ description de la clé"]
```

Le certificat feuille transporte une **description de la clé**, écrite par le matériel sécurisé :

- le **défi** transmis par l'application (fraîcheur) ;
- le **nom du package et l'empreinte du certificat de signature** de l'application qui a créé la clé ;
- l'**état du démarrage vérifié (verified boot)** : le bootloader est-il verrouillé et le système d'exploitation est-il bien celui signé par le fabricant ;
- le **niveau de sécurité** : TEE ou StrongBox (une clé logicielle est refusée) ;
- le **niveau de correctif** du système d'exploitation.

Le serveur vérifie la chaîne jusqu'aux certificats racines publiés par Google. Cela fonctionne hors ligne et sans quota. Cela fonctionne aussi sur les appareils sans Google Play, ce qui en fait le bon choix pour les applications distribuées en dehors du Play Store.

:::caution[Keyboxes divulguées]
Les appareils plus anciens recevaient leur clé d'attestation en usine (« keybox »), et certaines de ces clés ont fuité. Tant que Google ne révoque pas une clé divulguée, son détenteur peut forger des attestations. La bibliothèque vérifie la liste de révocation de Google. Pour la garantie la plus forte, `requireRemoteProvisioning` n'accepte que les clés émises via Remote Key Provisioning, délivrées par Google pour une courte durée et révocables par appareil. Les appareils plus anciens qui n'en disposent pas sont alors refusés.
:::

## Quelle approche choisir

| | App Attest | Play Integrity | Attestation de clé |
| --- | --- | --- | --- |
| Plateforme | iOS 14+ (le client d'exemple cible iOS 15+) | Android avec Google Play | Android, avec ou sans Google Play |
| Qui se porte garant | Apple | Google Play | Le matériel sécurisé de l'appareil, certifié par Google |
| Prouve l'application | Team ID + bundle ID | Package + certificat de signature + binaire Play exact | Package + certificat de signature |
| Prouve l'appareil | Appareil Apple authentique | Appareil certifié Play et non modifié | Bootloader verrouillé, OS vérifié |
| Appel réseau par attestation | Apple | Google Play (et l'API Google avec `googleApi`) | Aucun |
| Quota | Pas de quota par app, mais Apple peut limiter les pics importants de nouvelles clés : déployez progressivement | Quota quotidien (10 000 par défaut) | Aucun |
| Configuration | `ios` | `android.playIntegrity` | `android.keyAttestation` |

Sur Android, vous configurez **exactement un seul** des deux flux. Si les deux étaient acceptés, un attaquant choisirait simplement le plus facile à contourner.

## Ce que la bibliothèque ajoute : une attestation, puis des vérifications peu coûteuses

Solliciter Apple ou Google à chaque requête serait lent et épuiserait les quotas. La bibliothèque atteste un appareil **une seule fois**, lui délivre un **jeton** à courte durée de vie, et exige une **signature** sur chaque requête.

### Étape 1 : attester une fois

L'application récupère un défi auprès de votre serveur et atteste sa nouvelle clé, comme dans les schémas ci-dessus. Le serveur stocke la clé publique de l'appareil (un **enregistrement de clé**) et répond avec un **jeton** : un JWT signé valable une heure par défaut.

### Étape 2 : renouveler avec une signature

Lorsque le jeton expire, l'application ne s'atteste pas de nouveau. Elle signe un nouveau défi avec sa clé (`ios/assert` ou `android/assert`) et obtient un nouveau jeton. Cela ne nécessite aucun appel à Apple ni à Google. Toutes les quelques semaines (`reattestAfterSeconds`), ou dès que votre politique change, le serveur redemande une attestation complète.

### Étape 3 : chaque requête API est signée

Le jeton seul serait un secret au porteur : il suffirait de le copier pour l'utiliser ailleurs. Chaque requête transporte donc aussi une **preuve** : une signature, effectuée par la clé de l'appareil, couvrant la requête elle-même.

```mermaid
sequenceDiagram
    participant App as Votre app
    participant API as Votre backend
    App->>App: Signer l'hôte, la méthode, le chemin, l'heure, le nonce,<br/>le hachage du corps et l'en-tête Authorization
    App->>API: Requête + X-App-Check (jeton) + X-App-Check-Proof
    API->>API: 1. Vérifier la signature du jeton (sans stockage)
    API->>API: 2. Vérifier la preuve avec la clé contenue dans le jeton
    API->>API: 3. Comparer le corps avec son hachage signé
    API-->>App: Réponse de votre API
```

Le jeton indique la clé publique de l'appareil : vérifier la preuve ne nécessite donc aucune requête en base de données. Une requête capturée sur le réseau ne peut pas être modifiée (autre chemin, autre corps ou autre compte) sans invalider la signature, et elle expire au bout d'une minute environ. `oneTimeProofs` refuse même un renvoi à l'identique dans cette minute.

```mermaid
stateDiagram-v2
    [*] --> NoKey
    NoKey --> Registered: attestation (Apple / Google / matériel)
    Registered --> HasToken: jeton émis
    HasToken --> HasToken: requêtes API, chacune signée
    HasToken --> Registered: jeton expiré, renouvellement par signature
    Registered --> NoKey: unknown_key ou reattestation_required
```

## Ce contre quoi cela protège

| Menace | Bloquée ? | Comment |
| --- | --- | --- |
| Scripts et bots appelant votre API directement | Oui | Pas d'attestation, pas de jeton |
| Application modifiée ou reconditionnée | Oui | Son identité de signature n'est pas la vôtre |
| Émulateurs, simulateurs, fermes de bots sur appareils virtuels | Oui | Ils ne peuvent pas s'attester (utilisez des jetons de débogage pour vos propres tests) |
| Rejeu d'une attestation ou d'un renouvellement | Oui | Les défis sont signés, expirent et sont à usage unique |
| Jeton copié hors de l'appareil | Oui | Les requêtes doivent être signées par la clé matérielle |
| Requête capturée puis renvoyée ou altérée | Oui | Signature couvrant toute la requête ; `oneTimeProofs` contre les renvois exacts |
| Votre vraie app pilotée par un outil de hooking sur un appareil jailbreaké ou rooté | Partiellement | L'attestation prouve l'app et l'appareil, pas l'intégrité à l'exécution. Limitez par `caller.deviceId`, vérifiez les règles métier |
| Appareil Android avec une keybox divulguée et non révoquée | Partiellement | Liste de révocation ; `requireRemoteProvisioning` ou `MEETS_STRONG_INTEGRITY` ferment cette brèche |
| Play Integrity sans `hardwareKey`, clé extraite après un bon verdict | Non | Activez `hardwareKey` |

L'attestation d'application augmente fortement le coût des abus. Elle ne remplace ni l'authentification, ni l'autorisation, ni les limitations de débit : conservez-les et utilisez `caller.deviceId` comme signal supplémentaire.

## Glossaire

| Terme | Signification |
| --- | --- |
| Défi (`challenge`) | Valeur aléatoire issue de votre serveur, valable 5 minutes et à usage unique. Prouve qu'une attestation ou une signature est fraîche. |
| Attestation | Déclaration signée par Apple, Google ou le matériel de l'appareil au sujet d'une clé, d'une application et d'un appareil. |
| Clé d'appareil | Clé P-256 créée dans le matériel sécurisé de l'appareil. Sa partie privée ne quitte jamais l'appareil. |
| Enregistrement de clé | Ce que le serveur stocke par clé d'appareil : la clé publique et ce que l'attestation a établi. |
| Jeton (`token`) | JWT à courte durée de vie émis par le serveur après une attestation ou un renouvellement. Envoyé dans `X-App-Check`. |
| Preuve (`proof`) | Signature réalisée par la clé d'appareil sur une requête API donnée. Envoyée dans `X-App-Check-Proof`. |
| Jeton de débogage | Secret que les builds de développement sur simulateurs et émulateurs échangent contre un jeton. Jamais en production. |

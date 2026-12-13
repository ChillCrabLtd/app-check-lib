---
title: "Clés, certificats et confiance"
description: "Comment fonctionnent les clés publiques et privées, ce que sont les certificats racines Apple et Google, comment se vérifient les chaînes de certificats et pourquoi les attaquants ne peuvent falsifier ni attestations ni preuves."
---

L'attestation d'application repose sur deux principes simples de cryptographie à clé publique : les **paires de clés asymétriques** (une clé qui signe et une clé correspondante qui vérifie) et les **chaînes de certificats** ancrées dans les **certificats racines d'Apple et de Google**. Cette page explique comment ces mécanismes s'articulent et pourquoi chaque tentative de falsification courante échoue.

## Clé privée et clé publique

Contrairement à un mot de passe ou à une clé API — où les deux parties partagent le même secret —, la cryptographie asymétrique génère une **paire** de clés mathématiquement liées (cette bibliothèque utilise **ECDSA sur la courbe P-256**) :

- **Clé privée :** reste secrète sur l'appareil. Elle sert à créer une **signature numérique** sur n'importe quel message.
- **Clé publique :** partagée librement avec votre serveur. Quiconque la détient peut **vérifier** qu'une signature a bien été produite par la clé privée correspondante pour ce message exact.

```mermaid
flowchart LR
    Msg["Message<br/>(défi ou requête HTTP)"] --> Sign["Signer avec la clé privée<br/>(dans le matériel du téléphone)"]
    Sign --> Sig["Signature numérique"]
    Msg --> Verify["Vérifier avec la clé publique<br/>(sur votre backend)"]
    Sig --> Verify
    Verify --> Res["Valide uniquement si la clé<br/>et chaque octet correspondent"]
```

Trois propriétés rendent ce mécanisme efficace :

1. **Relation à sens unique :** calculer la clé publique à partir de la clé privée est instantané, mais recalculer la clé privée à partir de la clé publique — ou même de millions de signatures — est mathématiquement infaisable.
2. **Liaison au message :** modifier ne serait-ce qu'un seul octet du message (par exemple changer `/orders/1` en `/orders/2`, ou altérer le corps JSON) fait immédiatement échouer la vérification.
3. **Aucun secret partagé sur le serveur :** votre backend ne stocke jamais que la **clé publique** de l'appareil. Même si quelqu'un lit l'intégralité de votre base de données, il reste incapable de signer des requêtes au nom de cet appareil.

### Pourquoi la clé privée doit résider dans le matériel

Si une application générait une clé privée ordinaire par logiciel (enregistrée dans les préférences de l'application ou en mémoire), un attaquant disposant d'un téléphone rooté ou d'un émulateur pourrait extraire le fichier de clé et l'exécuter depuis un serveur de bots.

Au lieu de cela, iOS (**Secure Enclave**) et Android (**TEE** ou **StrongBox**) génèrent la clé privée *à l'intérieur d'une puce matérielle isolée*. La puce n'expose qu'une seule opération à l'application : *« voici un hachage, signe-le »*. Il n'existe aucune instruction permettant de lire ou d'exporter les octets de la clé privée hors de la puce.

## Qu'est-ce qu'un certificat ?

À elle seule, une clé publique prouve uniquement *« la personne qui a signé ce message détient la clé privée correspondante »*. Elle ne prouve **pas** *qui* a généré cette clé : un attaquant sur un ordinateur portable peut générer une paire de clés P-256 en une milliseconde.

Un **certificat** résout ce problème. C'est un document structuré contenant :

1. Une **clé publique** (la clé du sujet),
2. Des **déclarations** à propos de cette clé (quelle application l'a créée, si la puce est du matériel authentique, si le bootloader est verrouillé, le hachage du défi), et
3. Une **signature** couvrant l'ensemble de ces champs, produite par la **clé privée d'un émetteur** de confiance.

Comme la signature couvre à la fois la clé publique et les déclarations, personne ne peut modifier une déclaration (par exemple remplacer le nom du package ou le défi) sans invalider la signature de l'émetteur.

## Certificats racines Apple et Google

Comment votre backend sait-il qu'il peut faire confiance à l'émetteur qui a signé le certificat ? En remontant une **chaîne de certificats** jusqu'à un **certificat racine** auquel votre backend fait déjà confiance avant même l'arrivée de toute requête.

- **Apple App Attest Root CA :** le certificat racine de plus haut niveau d'Apple pour App Attest.
- **Google Hardware Attestation Root CAs :** les certificats racines publiés par Google pour l'attestation de clé Android (ainsi que les clés de signature et de chiffrement de Google pour Play Integrity).

Ces certificats racines sont **épinglés (intégrés en dur) dans `@chillcrab/app-check`**. Votre backend ne fait jamais confiance à un certificat racine envoyé par le client : si un client inclut une racine dans sa chaîne, la bibliothèque l'écarte et vérifie uniquement la chaîne par rapport aux racines Apple ou Google épinglées.

```mermaid
flowchart TB
    Root["AC racine épinglée<br/>(Apple ou Google, intégrée dans la bibliothèque)"]
    Inter["Certificat d'AC intermédiaire<br/>(signé par l'AC racine)"]
    Attest["Certificat d'attestation d'appareil / de lot<br/>(signé par l'AC intermédiaire)"]
    Leaf["Certificat feuille : clé de votre app<br/>+ App ID, état du démarrage, défi<br/>(signé par la clé d'attestation de l'appareil)"]

    Root -- "vérifie la signature de" --> Inter
    Inter -- "vérifie la signature de" --> Attest
    Attest -- "vérifie la signature de" --> Leaf
```

Lorsque votre serveur reçoit une attestation, il vérifie chaque maillon dans l'ordre :

1. La **clé publique de l'AC racine épinglée** vérifie-t-elle la signature apposée sur l'**AC intermédiaire** ?
2. La **clé publique de l'AC intermédiaire** vérifie-t-elle le certificat suivant, jusqu'au **certificat feuille** ?
3. Tous les certificats sont-ils dans leur période de validité, et aucun ne figure-t-il sur la **liste de révocation** de Google (Android) ?
4. Les déclarations contenues dans le certificat feuille correspondent-elles à **votre** application (`teamId` + `bundleId` sur iOS ; `packageName` + `certificateSha256Digests` sur Android), à un appareil verrouillé et vérifié, et au **défi exact et frais** que votre serveur vient d'émettre ?

Si chaque étape réussit, votre backend dispose alors d'une preuve cryptographique — garantie par Apple ou Google — que cette clé publique précise réside dans un matériel authentique exécutant votre véritable application.

:::note[Et pour Play Integrity ?]
Play Integrity repose sur le même principe de clé publique, dans une enveloppe différente : Google Play signe (et chiffre) un verdict JSON à l'aide des clés de Google. Votre serveur vérifie la signature de Google localement grâce à vos `responseKeys` (ou via l'API `decodeIntegrityToken` de Google) et contrôle que le champ `requestHash` du verdict correspond bien à `hash(challenge + clé publique de l'appareil)`. L'activation de `hardwareKey` ajoute en plus la chaîne de certificats matériels ci-dessus.
:::

## Comment les attaquants tentent de le falsifier — et pourquoi chaque tentative échoue

| Tentative d'attaque | Ce que tente l'attaquant | Pourquoi elle échoue |
| --- | --- | --- |
| **Falsifier une signature** | Deviner ou forger une signature pour la clé publique d'un véritable appareil sans posséder la clé privée | Casser ECDSA P-256 exigerait de résoudre le problème du logarithme discret sur courbe elliptique, ce qui est hors de portée sur le plan calculatoire. |
| **Créer une fausse chaîne de certificats** | Générer sa propre AC racine, émettre un certificat feuille revendiquant votre identifiant d'application et votre défi, puis l'envoyer | La bibliothèque ignore les racines fournies par le client et vérifie strictement la chaîne par rapport aux **AC racines Apple / Google épinglées**. Sa racine est rejetée avec `attestation_rejected`. |
| **Altérer un vrai certificat** | Récupérer un certificat valide d'une autre application ou d'un ancien défi et y modifier l'identifiant d'application ou le défi | Modifier le moindre octet brise la signature de l'AC parente couvrant le certificat feuille. La vérification échoue immédiatement. |
| **Rejouer une vraie attestation** | Capturer la charge utile `ios/attest` ou `android/*` d'un téléphone authentique et la renvoyer | Chaque attestation doit lier un `challenge` aléatoire, signé par le serveur, qui expire au bout de 5 minutes et est marqué comme consommé de façon atomique dès la première utilisation (`invalid_challenge`). |
| **Voler un jeton `X-App-Check` valide** | Extraire le JWT du trafic réseau ou de la mémoire et appeler votre API depuis un script | Le jeton contient la `publicKey` de l'appareil. Chaque requête API exige également `X-App-Check-Proof`, signé par la clé privée matérielle correspondante. Sans la puce du téléphone, le jeton est inutilisable (`proof_invalid`). |
| **Modifier ou rejouer une requête API signée** | Intercepter une requête valide et changer le chemin, le corps JSON ou le jeton utilisateur `Authorization`, ou la renvoyer telle quelle | `X-App-Check-Proof` signe l'hôte, la méthode, le chemin + la chaîne de requête, l'horodatage, le nonce, le SHA-256 du corps brut et le SHA-256 de `Authorization`. Toute modification invalide la signature ; les preuves expirent après 60 s et `oneTimeProofs` bloque les renvois à l'identique. |
| **Utiliser une keybox d'usine Android divulguée** | Charger une clé d'attestation fabricant ayant fuité sur un appareil rooté pour fabriquer des certificats matériels | La bibliothèque vérifie automatiquement la **liste de révocation** de Google. Pour la protection la plus élevée, activez `requireRemoteProvisioning` (attestation de clé) ou `MEETS_STRONG_INTEGRITY` (Play Integrity), qui n'acceptent que des clés approvisionnées à distance, propres à chaque appareil et à courte durée de vie. |

## Vue d'ensemble en un seul flux

```mermaid
sequenceDiagram
    autonumber
    participant Device as Matériel du téléphone (Clé privée)
    participant CA as Apple / Google (AC racine)
    participant Server as Votre backend (AC racine épinglée)

    Server-->>Device: 1. Défi frais à usage unique
    Device->>CA: 2. Le matériel prouve clé + app + défi
    CA-->>Device: 3. Chaîne de certificats signée
    Device->>Server: 4. Chaîne de certificats + défi
    Server->>Server: 5. Vérifier la chaîne jusqu'à l'AC racine épinglée<br/>Enregistrer la clé publique, émettre le jeton JWT
    Server-->>Device: 6. Jeton à courte durée de vie (embarque la clé publique)
    Device->>Server: 7. Requête API + jeton + signature par la clé privée
    Server->>Server: 8. Vérifier le jeton et la signature avec la clé publique<br/>(aucun accès BDD, aucun appel à Apple/Google)
```

Envie de découvrir le même processus sous la forme d'une histoire visuelle rapide, sans termes cryptographiques ? Lisez [Une histoire concrète](/app-check-lib/fr/guide/story/).

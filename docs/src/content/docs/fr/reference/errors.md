---
title: "Codes d'erreur"
description: "Référence de tous les codes AppCheckError, des statuts HTTP et des actions attendues côté client."
---

Chaque échec est une `AppCheckError` dotée d'un `code`, d'un statut HTTP `status` fixe, d'un `publicMessage` générique pouvant être renvoyé en toute sécurité, et d'un `message` précis destiné à vos journaux. `appCheck.errorResult(error)` transforme toute erreur en réponse :

```json
{ "error": { "code": "token_expired", "message": "The app check token has expired." } }
```

Les codes 4xx indiquent au client comment réagir. Les codes 5xx signalent un problème côté serveur : configuration, bug ou fournisseur injoignable.

## Échanges (`/app-check/*`)

| Code | Statut | Signification | Action attendue côté client |
| --- | --- | --- | --- |
| `invalid_request` | 400 | Champ manquant, mal formé ou trop volumineux | Corrigez le client ; ne réessayez pas tel quel |
| `payload_too_large` | 413 | Corps dépassant la limite | Corrigez le client |
| `invalid_challenge` | 400 | Défi expiré, déjà utilisé ou n'émanant pas de ce serveur | Récupérez un nouveau défi et réessayez |
| `attestation_rejected` | 403 | L'attestation a échoué à une vérification (application, appareil, environnement, politique) | Ne réessayez pas en boucle ; la raison figure dans les journaux du serveur |
| `assertion_rejected` | 403 | Une signature de renouvellement n'a pas été vérifiée (mauvaise clé ou assertion iOS rejouée) | Généralement un bug client ; si cela persiste, attestez une nouvelle clé |
| `unknown_key` | 401 | Le serveur ne connaît pas cette clé (expirée, supprimée, jamais enregistrée) | Supprimez la clé et attestez-en une nouvelle |
| `reattestation_required` | 401 | La clé doit subir une nouvelle attestation ou la politique a changé | Supprimez la clé et attestez-en une nouvelle |
| `provider_unavailable` | 503 | L'API de Google ou la liste de révocation Android est injoignable | Temporisez en respectant `Retry-After` |
| `platform_not_configured` | 404 | Le serveur n'a pas de configuration `ios`, pas de configuration `android`, ou pas ce flux Android | Corrigez la configuration du serveur ou du client |
| `not_found` | 404 | Route inconnue, ou `debug` sur un serveur sans jetons de débogage | Vérifiez l'URL |
| `method_not_allowed` | 405 | Méthode différente de `POST` | Utilisez `POST` |

## Requêtes API (`check`, `checkRequest`)

| Code | Statut | Signification | Action attendue côté client |
| --- | --- | --- | --- |
| `token_missing` | 401 | Aucun en-tête `X-App-Check` | Obtenez un jeton |
| `token_invalid` | 401 | Mauvaise signature, mauvais émetteur, jeton de débogage ou de développement non accepté ici | Supprimez le jeton, renouvelez-le et réessayez une fois |
| `token_expired` | 401 | Le jeton a expiré | Renouvelez-le et réessayez une fois |
| `proof_missing` | 401 | Aucun en-tête `X-App-Check-Proof` | Signez la requête |
| `proof_invalid` | 401 | Mauvaise signature, mauvais hôte, corps non conforme, horodatage hors fenêtre ou nonce réutilisé | Renouvelez le jeton (resynchronise l'horloge), signez à nouveau et réessayez une fois |
| `payload_too_large` | 413 | Corps dépassant `maxBodyBytes` pour la vérification de preuve | Utilisez `verifyBody: false` sur les routes d'upload |

## Codes côté serveur

| Code | Statut | Signification |
| --- | --- | --- |
| `misconfigured` | 500 | Levé par `createAppCheck` au démarrage pour une configuration invalide, ou à l'exécution lorsque l'API est mal appelée (ex. `check` sans `body`) |
| `internal_error` | 500 | Erreur inattendue, comme un stockage indisponible. L'erreur d'origine figure dans le champ `error` de `onEvent` |

## Voir la raison

Le champ `message` dans les réponses est volontairement générique : une raison détaillée aide les attaquants à ajuster leurs tentatives. Pour la consulter :

- journalisez `event.reason` dans `onEvent` (toujours disponible), ou
- définissez `exposeErrorDetails: true` sur un serveur de **développement** pour l'inclure dans les réponses.

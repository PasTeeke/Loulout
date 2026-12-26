# Sécurité

## Authentification et sessions

Les mots de passe locaux sont chiffrés avec bcrypt (facteur de coût configurable). L'authentification annuaire se fait en LDAPS avec un enchaînement bind service → recherche → bind utilisateur, les filtres étant échappés selon la RFC 4515 pour prévenir l'injection LDAP. Les sessions reposent sur des jetons JWT signés d'une durée de 12 h ; surtout, **chaque requête revalide le compte en base** : un utilisateur suspendu ou supprimé perd l'accès immédiatement, sans attendre l'expiration du jeton. La connexion est protégée par un limiteur de débit contre le bourrinage.

## Autorisation

Le contrôle d'accès est **par module** et à trois niveaux (lecteur, modificateur, administrateur). Il est appliqué côté serveur sur chaque route sensible, l'interface ne fait que refléter ces droits, elle ne les remplace pas. Une action interdite renvoie un code 403, y compris si elle est tentée directement contre l'API.

## En-têtes et transport

Helmet pose les en-têtes de sécurité et une politique de contenu (CSP) explicite. En production, servez toujours derrière HTTPS (surcouche Caddy fournie). CORS est restreignable via `CORS_ORIGIN`.

## Journalisation

Un journal d'audit trace les événements sensibles : connexions réussies et échouées, création/suspension/suppression de comptes, modification de droits, création d'objets, exécutions de collecte, liens de corrélation. Chaque entrée conserve l'acteur, l'action, l'objet et l'adresse IP.

## Cloisonnement et air-gapped

Louloute peut fonctionner sans aucun accès Internet : `LOULOUTE_FEED_ALLOW_EGRESS=false` coupe toute sortie des connecteurs de veille. L'IA est désactivée par défaut et n'émet aucun appel tant qu'une clé n'est pas configurée. En environnement cloisonné, alimentez la plateforme via l'ingestion native et l'import manuel d'IOC/CVE.

## Durcissement recommandé

Générez des secrets robustes (`JWT_SECRET`, `INGEST_TOKEN`, mots de passe) et ne réutilisez jamais les valeurs d'exemple. Changez le mot de passe de l'administrateur initial dès la première connexion. Réservez le niveau `admin` du module `administration` à un très petit nombre de personnes. Activez la vérification stricte des certificats (`*_TLS_REJECT_UNAUTHORIZED=true`) dès que vous disposez d'une PKI interne. Restreignez l'accès réseau au port d'ingestion aux seuls collecteurs. Sauvegardez régulièrement et testez vos restaurations.

## Le conteneur

L'image backend tourne sous un utilisateur non-root, avec un init minimal (tini) pour la gestion des signaux, et n'embarque que les dépendances de production. Les volumes de données sont séparés du code.

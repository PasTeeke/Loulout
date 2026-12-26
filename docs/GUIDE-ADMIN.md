# Guide de l'administrateur

L'onglet « Administration » n'est visible qu'aux titulaires du droit `admin` sur le module administration. Il regroupe quatre volets.

## Utilisateurs et droits

Vous y créez les comptes locaux (sauf si l'authentification Active Directory est active, auquel cas les comptes sont provisionnés à la connexion) et gérez, pour chaque utilisateur, ses **droits par module**. Pour chaque module (tableau de bord, veille, CTI, hunting, SIEM, corrélations, administration), attribuez le niveau *lecteur* (consultation), *modificateur* (création/édition) ou *administrateur*, ou laissez « aucun accès ». Vous pouvez **suspendre** un compte : l'effet est immédiat, la personne perd l'accès à la requête suivante même si sa session était ouverte. La suppression est définitive (vous ne pouvez pas supprimer votre propre compte).

En contexte Active Directory, les droits dérivent des groupes (voir `LDAP.md`). Vous pouvez ajuster ponctuellement les droits d'un compte, mais ils seront réalignés sur l'annuaire à sa prochaine connexion si un mapping existe.

## Modules

Vous activez ou désactivez chaque module de la plateforme. Un module désactivé disparaît de la navigation pour tous les utilisateurs ; les données sous-jacentes sont conservées et réapparaissent à la réactivation. Le module administration ne peut pas être désactivé.

## Réglages et IA

Vous y configurez l'**assistant IA** : activation, fournisseur (Anthropic ou tout service compatible OpenAI, y compris auto-hébergé via une URL de base), modèle et clé API. La clé n'est jamais renvoyée à l'interface. Le bouton « Tester la connexion » valide la configuration. Ce volet récapitule aussi l'état de la **collecte de veille** (planification, poll, egress, clés) et de la **brique SIEM** (fournisseur, disponibilité), paramètres qui se règlent, eux, par variables d'environnement (voir `CONFIGURATION.md`).

## Journal d'audit

Vous y consultez la trace horodatée des actions sensibles : connexions réussies et échouées, gestion des comptes et des droits, créations d'objets, collectes, liens de corrélation, avec l'acteur et l'adresse IP. C'est votre première ressource en cas d'investigation interne ou de revue de conformité.

## Bonnes pratiques d'administration

Appliquez le moindre privilège : n'accordez `modificateur` ou `admin` qu'aux personnes qui en ont besoin, et limitez au strict nécessaire les titulaires du droit d'administration. Changez le mot de passe du compte initial dès la mise en service. Passez en revue périodiquement le journal d'audit et la liste des comptes. En environnement sensible, coupez l'accès Internet des connecteurs (`LOULOUTE_FEED_ALLOW_EGRESS=false`) et n'activez l'IA que si votre politique le permet.

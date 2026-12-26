# Intégration Active Directory (LDAPS)

Louloute peut déléguer l'authentification à un annuaire Active Directory et **dériver automatiquement les droits par module** à partir des groupes de sécurité de l'utilisateur.

## Principe

Quand `LDAP_ENABLED=true`, la connexion avec le sélecteur « Active Directory » déclenche l'enchaînement suivant : le backend se connecte à l'annuaire avec le compte de service (`LDAP_BIND_DN`), recherche l'utilisateur via `LDAP_USER_FILTER`, tente un bind avec le mot de passe fourni (c'est la vérification du mot de passe), puis lit les groupes de l'utilisateur. Le compte est créé ou mis à jour dans Louloute (provisioning à la volée), et ses droits par module sont calculés depuis ses groupes. Les mots de passe AD ne sont jamais stockés.

## Configuration minimale

```
LDAP_ENABLED=true
LDAP_URL=ldaps://dc01.entreprise.local:636
LDAP_BASE_DN=dc=entreprise,dc=local
LDAP_BIND_DN=cn=svc-louloute,ou=Services,dc=entreprise,dc=local
LDAP_BIND_PASSWORD=<mot de passe du compte de service>
LDAP_DEFAULT_DOMAIN=entreprise.local
```

Le compte de service n'a besoin que d'un accès en lecture à l'annuaire. Utilisez impérativement LDAPS (port 636) : les identifiants transitent sinon en clair.

## Mapping des groupes vers les droits par module

`LDAP_GROUP_PERM_MAP` est un objet JSON (sur une seule ligne) qui associe le nom court (CN) de chaque groupe AD à un ensemble de droits par module. Exemple :

```json
{
  "BlueTeam-Admins":    {"administration":"admin","dashboard":"admin","veille":"admin","cti":"admin","hunting":"admin","siem":"admin","correlation":"admin"},
  "BlueTeam-Analystes": {"dashboard":"viewer","veille":"modificateur","cti":"modificateur","hunting":"modificateur","siem":"viewer","correlation":"viewer"},
  "BlueTeam-Lecture":   {"dashboard":"viewer","veille":"viewer","cti":"viewer","siem":"viewer"}
}
```

Un utilisateur membre de plusieurs groupes cumule les droits, le niveau le plus élevé l'emportant pour chaque module. `LDAP_DEFAULT_PERMS` définit ce que reçoit un compte authentifié mais sans groupe mappé (par défaut `{}` : aucun accès, à charge pour un administrateur d'attribuer les droits manuellement). Ces droits sont réappliqués à chaque connexion : la source de vérité reste l'annuaire.

## Groupes imbriqués

Si vos droits reposent sur des groupes imbriqués, indiquez `LDAP_GROUP_BASE_DN` (racine de recherche des groupes) et `LDAP_GROUP_NESTED=true` pour résoudre l'appartenance transitive.

## Certificats

En présence d'une PKI interne, fournissez l'autorité de certification dans `LDAP_CA` (texte PEM). Ne laissez la vérification désactivée que le temps d'une validation initiale.

## Cohabitation locale / annuaire

Lorsque LDAP est actif, la création de comptes **locaux** depuis l'interface est bloquée (les comptes viennent de l'annuaire). Les administrateurs peuvent toujours ajuster ponctuellement les droits dans l'interface ; ils seront réalignés sur l'annuaire à la prochaine connexion si un mapping existe pour l'utilisateur.

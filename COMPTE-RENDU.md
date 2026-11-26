# TP4 — Limiter les données DynamoDB avec IAM FGAC

| | |
|---|---|
| **Étudiant** | Morlion Colin |
| **Module** | Gouvernance des identités et des habilitations — M. Jabbari, 2026-2027 |
| **Entreprise (fictive)** | Nova Services |
| **Date de réalisation** | 26/11/2026 |
| **Compte AWS / région** | 770359036015 / eu-north-1 `preuves/01-admin-identite.txt` |

## 1. Objectif

Traduire un besoin métier de consultation (le support lit l'identifiant, le nom et l'e-mail d'un utilisateur de l'annuaire) en **permissions IAM minimales**, puis **démontrer par des tests** que les accès autorisés passent et que tout le reste est refusé : attributs sensibles (`ssn`, `internal_note`), lecture complète, écriture, puis tout dossier autre que `001`.

## 2. Fiche de décision d'habilitation

Une policy techniquement valide ne vaut pas approbation métier. La décision qui la justifie est donc tracée ici.

| Élément | Valeur |
|---|---|
| Demandeur | Équipe Support Nova Services |
| Propriétaire des données | Responsable de l'annuaire utilisateurs (DynamoDB `NovaUsersTP2A`) |
| Bénéficiaire technique | Utilisateur IAM `tp2a-dynamo-reader` (client technique de labo) |
| Besoin | Consulter un utilisateur pour traiter une demande de support |
| Actions approuvées | Lecture seule : `GetItem`, `Query` (+ `Scan` en V1 uniquement) |
| Attributs approuvés | `id`, `username`, `email` |
| Attributs refusés | `ssn` (identifiant sensible fictif), `internal_note` (notes internes) |
| Périmètre d'items | V1 : tous les dossiers · V2 (demande du responsable) : dossier `001` uniquement |
| Durée / revue | Séance de TP, accès révoqué en fin de séance (§8). En production : revue à 90 jours, soit le 24/02/2027 |
| Approbateur | Responsable du support (fictif) |

## 3. Démarche et preuves

Méthode : les ressources sont créées **dans la console**, et la vérification se fait **en CLI**. Toutes les commandes de vérification passent par le script [`tp4.sh`](tp4.sh). Pour chaque test, il enregistre dans `preuves/` la commande exacte, l'horodatage UTC, le code retour, la sortie brute et le verdict (attendu ou observé). Il contrôle aussi automatiquement qu'aucune réponse autorisée ne contient `ssn` ni `internal_note`.

Hygiène des secrets : la configuration et les credentials CLI sont isolés dans `.secrets/` (droits 700/600, exclus par `.gitignore`). Le profil admin utilise `aws login` (credentials temporaires, MFA), et aucune clé administrateur n'a été créée. La clé du reader n'apparaît dans aucun livrable.

| Étape | Action | Preuve |
|---|---|---|
| §1 | Outils (AWS CLI 2.42.4, Python 3.13.5), Free plan vérifié (Gratuit, 100 $ de crédits, projet `nova-iam-Colin` actif) | `preuves/00-outils.txt`, `captures/00-free-plan.png`, `captures/00-projet.png` |
| §2 | Session admin temporaire via `aws login` (rôle `AccountFullAccessRole`, aucune clé admin), région `eu-north-1` | `preuves/01-admin-identite.txt`, `captures/01-login-cli.png` |
| §3 | Table `NovaUsersTP2A` (PK `id` String, On-demand) et 2 items | `preuves/02-table-describe.txt`, `03-admin-item-001.txt`, `04-admin-item-002.txt`, `captures/02-table-creation.png`, `02-table-active.png`, `03-items.png` (On-demand `PAY_PER_REQUEST`, classe `STANDARD` confirmés en CLI) |
| §4 | Utilisateur sans permission, authentifié mais refusé | `preuves/05-reader-identite.txt`, `06-reader-permissions-initiales.txt`, `T00.txt`, `captures/04-user-sans-permission.png` |
| §5 | Policy inline `TP2AFGAC` V1 | `policies/TP2AFGAC-v1.json`, `preuves/11-policy-effective-v1.txt`, `captures/06-policy-v1.png` |
| §6–7 | Tests V1 (projection, Query, Scan, écriture) | `preuves/T01` → `T08`, `captures/06b-tests-v1.png` |
| Restriction | Policy V2 avec `dynamodb:LeadingKeys` = `001` | `policies/TP2AFGAC-v2.json`, `preuves/12-policy-effective-v2.txt`, `captures/07-policy-v2.png` |
| Restriction | Tests V2 | `preuves/T11` → `T18`, `19-admin-item-999-absent.txt`, `captures/07b-tests-v2.png` |
| §8 | Nettoyage console, confirmé en CLI | `preuves/T21`, `T22`, `captures/08-nettoyage-clé.png`, `08-supression-clé.png`, `08-supression-user.png`, `08-supression-table.png`, `08-nettoyage.png` |

> `11-policy-effective-*.txt` est la sortie de `aws iam get-user-policy`. Elle prouve que la policy **réellement en vigueur** est celle qui a été testée. `*-policies-utilisateur-*.txt` prouve qu'**aucune autre autorisation** (policy attachée, groupe) ne vient élargir l'accès.

## 4. Les deux versions de la policy

### V1 : limitation des attributs (`policies/TP2AFGAC-v1.json`)

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "ReadPublicAttributes",
    "Effect": "Allow",
    "Action": ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan"],
    "Resource": "arn:aws:dynamodb:REGION:COMPTE:table/NovaUsersTP2A",
    "Condition": {
      "ForAllValues:StringEquals": { "dynamodb:Attributes": ["id", "username", "email"] },
      "StringEqualsIfExists": { "dynamodb:Select": "SPECIFIC_ATTRIBUTES" },
      "Null": { "dynamodb:Attributes": "false" }
    }
  }]
}
```

- `ForAllValues:StringEquals` : **chacun** des attributs demandés doit appartenir à la liste blanche. Un seul attribut hors liste suffit à rendre la condition fausse, et la requête entière est refusée.
- `Null: false` : le contexte `dynamodb:Attributes` doit être présent. Sans ce contrôle, une requête sans projection (contexte vide) rendrait `ForAllValues` vrai par vacuité, et la lecture complète serait autorisée.
- `StringEqualsIfExists` sur `Select` : interdit `ALL_ATTRIBUTES`, `ALL_PROJECTED_ATTRIBUTES` et `COUNT` lorsque le paramètre est fourni.
- La ressource vise **la table seule**, pas ses index (`/index/*`) : aucune lecture par un index n'est accordée.

### V2 : attributs et dossier 001 (`policies/TP2AFGAC-v2.json`)

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "ReadPublicAttributesDossier001",
    "Effect": "Allow",
    "Action": ["dynamodb:GetItem", "dynamodb:Query"],
    "Resource": "arn:aws:dynamodb:REGION:COMPTE:table/NovaUsersTP2A",
    "Condition": {
      "ForAllValues:StringEquals": {
        "dynamodb:LeadingKeys": ["001"],
        "dynamodb:Attributes": ["id", "username", "email"]
      },
      "StringEqualsIfExists": { "dynamodb:Select": "SPECIFIC_ATTRIBUTES" },
      "Null": { "dynamodb:Attributes": "false", "dynamodb:LeadingKeys": "false" }
    }
  }]
}
```

Différences avec la V1 :
1. `dynamodb:LeadingKeys` limite la **valeur de clé de partition** accessible à `001`.
2. `Scan` est **retiré** : un Scan parcourt toutes les partitions et ne fournit pas de clé de partition, donc `LeadingKeys` ne peut pas le restreindre.
3. `Null: LeadingKeys = false` est ajouté, toujours pour éviter qu'un contexte absent rende `ForAllValues` vrai.
4. Les conditions d'un même bloc se combinent par un **ET** : il faut le bon dossier **et** les bons attributs.

## 5. Matrice des résultats observés

Matrice générée automatiquement par `./tp4.sh matrice` à partir des preuves.

<!-- MATRICE:DEBUT -->
| ID | Test | Attendu | Observé | Verdict | Décision d'habilitation | Preuve |
|---|---|---|---|---|---|---|
| T00 | Lecture sans aucune policy (projection id,username,email) | REFUSE | REFUSE | **CONFORME** | Authentifié ≠ habilité : aucun Allow → refus implicite | [preuves/T00.txt](preuves/T00.txt) |
| T01 | V1 GetItem 001 projection id,username,email | AUTORISE | AUTORISE | **CONFORME** | Attributs approuvés par le propriétaire → Allow (FGAC dynamodb:Attributes) | [preuves/T01.txt](preuves/T01.txt) |
| T02 | V1 GetItem 001 projection id,ssn | REFUSE | REFUSE | **CONFORME** | ssn hors liste blanche → ForAllValues faux → requête entière refusée | [preuves/T02.txt](preuves/T02.txt) |
| T03 | V1 GetItem 001 sans projection (lecture complète) | REFUSE | REFUSE | **CONFORME** | Pas de projection → dynamodb:Attributes absent → Null=false échoue → refus | [preuves/T03.txt](preuves/T03.txt) |
| T04 | V1 Query id=001 projection autorisée | AUTORISE | AUTORISE | **CONFORME** | Query sur attributs approuvés → Allow | [preuves/T04.txt](preuves/T04.txt) |
| T05 | V1 Scan projection autorisée (001 et 002 visibles) | AUTORISE | AUTORISE | **CONFORME** | V1 limite les attributs, pas les personnes → les 2 dossiers sortent | [preuves/T05.txt](preuves/T05.txt) |
| T06 | V1 Scan --select ALL_ATTRIBUTES | REFUSE | REFUSE | **CONFORME** | Select ≠ SPECIFIC_ATTRIBUTES et pas d'attributs → refus | [preuves/T06.txt](preuves/T06.txt) |
| T07 | V1 PutItem id=999 (écriture) | REFUSE | REFUSE | **CONFORME** | Support = lecture seule, PutItem non accordé → refus implicite | [preuves/T07.txt](preuves/T07.txt) |
| T08 | V1 --query côté client sans projection (anti-pattern) | REFUSE | REFUSE | **CONFORME** | --query filtre après réception : AWS voit une lecture complète → refus | [preuves/T08.txt](preuves/T08.txt) |
| T11 | V2 GetItem 001 projection autorisée | AUTORISE | AUTORISE | **CONFORME** | Dossier 001 + attributs approuvés → Allow | [preuves/T11.txt](preuves/T11.txt) |
| T12 | V2 GetItem 002 projection autorisée | REFUSE | REFUSE | **CONFORME** | Clé 002 hors dynamodb:LeadingKeys → refus | [preuves/T12.txt](preuves/T12.txt) |
| T13 | V2 Query id=001 projection autorisée | AUTORISE | AUTORISE | **CONFORME** | Query sur la partition 001 → Allow | [preuves/T13.txt](preuves/T13.txt) |
| T14 | V2 Query id=002 projection autorisée | REFUSE | REFUSE | **CONFORME** | Partition 002 hors périmètre → refus | [preuves/T14.txt](preuves/T14.txt) |
| T15 | V2 Scan projection autorisée | REFUSE | REFUSE | **CONFORME** | Scan retiré (il lit toutes les partitions, LeadingKeys inapplicable) → refus | [preuves/T15.txt](preuves/T15.txt) |
| T16 | V2 GetItem 001 projection id,ssn | REFUSE | REFUSE | **CONFORME** | Bon dossier mais attribut sensible → refus (les 2 conditions doivent être vraies) | [preuves/T16.txt](preuves/T16.txt) |
| T17 | V2 GetItem 001 sans projection | REFUSE | REFUSE | **CONFORME** | Lecture complète toujours interdite → refus | [preuves/T17.txt](preuves/T17.txt) |
| T18 | V2 PutItem id=999 (écriture) | REFUSE | REFUSE | **CONFORME** | Toujours lecture seule → refus | [preuves/T18.txt](preuves/T18.txt) |
| T21 | Nettoyage : table NovaUsersTP2A supprimée | INTROUVABLE | INTROUVABLE | **CONFORME** | Données fictives supprimées, pas de sauvegarde finale | [preuves/T21.txt](preuves/T21.txt) |
| T22 | Nettoyage : utilisateur tp2a-dynamo-reader supprimé | INTROUVABLE | INTROUVABLE | **CONFORME** | Identité technique et clé révoquées (fin de besoin) | [preuves/T22.txt](preuves/T22.txt) |
<!-- MATRICE:FIN -->

## 6. Analyse : chaque résultat relié à une décision

- **T00, authentifié mais pas habilité.** `sts get-caller-identity` réussit (l'identité est prouvée) alors que DynamoDB refuse. L'authentification ne donne aucun droit, et sans Allow explicite le refus implicite s'applique.
- **T01 et T04, besoin couvert.** Le support obtient exactement `id`, `username` et `email`. La vérification anti-fuite du script confirme qu'aucune valeur `FICTIF-*` ni `Demonstration interne` n'apparaît dans les réponses.
- **T02, pas de masquage silencieux.** Demander `id` et `ssn` provoque le refus de **toute** la requête. DynamoDB ne renvoie pas `id` seul en retirant `ssn`.
- **T03 et T08, lecture complète interdite.** Sans projection, AWS considère que tous les attributs sont demandés. Ajouter `--query` côté client n'y change rien : le filtrage n'aurait lieu qu'**après** la réception des données, et AWS refuse avant.
- **T05, limite de la V1.** Le Scan renvoie les coordonnées des **deux** utilisateurs. La V1 protège des attributs mais ne limite pas les personnes consultables, d'où la demande de restriction du responsable.
- **T06, T07, T18, moindre privilège.** `Select ALL_ATTRIBUTES` et l'écriture sont refusés : seul ce qui a été approuvé est accordé.
- **T11 à T17, restriction au dossier 001.** Le dossier `001` reste consultable (T11, T13). Le dossier `002` est refusé en GetItem comme en Query (T12, T14), le Scan n'est plus accordé (T15), et les restrictions d'attributs restent en vigueur (T16, T17).
- **T21 et T22, fin de cycle de vie.** Les erreurs « introuvable » confirment la suppression. Un AccessDenied ne l'aurait **pas** confirmée.

## 7. Réponses aux questions

**1. Pourquoi FGAC ne masque-t-il pas automatiquement une lecture complète ?**
IAM n'est pas un filtre de données : il évalue une **requête** et répond oui ou non avant toute exécution. Les clés de condition (`dynamodb:Attributes`, `Select`, `LeadingKeys`) décrivent ce qui est demandé. Si la demande sort du périmètre, la réponse est un refus global. Un masquage silencieux serait d'ailleurs dangereux, car l'application croirait lire l'item complet. C'est au client de demander explicitement les seuls attributs autorisés (projection).

**2. Quelle différence entre un attribut d'item et une permission IAM ?**
Un attribut est une **donnée** stockée dans l'item (`ssn`, `email`…). Il fait partie du modèle de données et ne porte aucun droit. Une permission IAM est une **règle d'autorisation** attachée à une identité : action, ressource, conditions. Le nom d'un attribut n'apparaît dans une permission que comme valeur de la clé de condition `dynamodb:Attributes`. Ajouter un attribut à un item n'accorde ni ne retire aucun accès.

**3. Pourquoi inclure la clé primaire dans les attributs autorisés ?**
DynamoDB compte la clé primaire dans les attributs demandés et renvoyés (pour `GetItem`, `Query` et `Scan`), et le support a besoin de `id` pour identifier le dossier. Si `id` ne figurait pas dans la liste blanche, une projection contenant `id` ferait échouer `ForAllValues` et la requête serait refusée. Le Query, qui s'appuie sur `id`, deviendrait inutilisable. Cela découle aussi du besoin : l'identifiant fait partie des données approuvées.

**4. Pourquoi `--query` ne protège-t-il pas les données côté AWS ?**
`--query` est un filtre JMESPath exécuté **localement** par la CLI sur une réponse déjà reçue. Les données ont donc traversé le réseau et se trouvent sur le poste. AWS n'en a pas connaissance : la requête envoyée ne contient aucune projection. À l'inverse, `--projection-expression` fait partie de la requête et IAM l'évalue (test T08).

**5. Pourquoi tester l'absence de projection ?**
C'est le cas le plus dangereux et le plus fréquent : un `GetItem` « naïf » renvoie tout l'item. Avec un opérateur `ForAllValues`, un contexte d'attributs vide est vrai par vacuité. Sans la condition `Null: false`, la lecture complète, avec `ssn` et `internal_note`, serait donc **autorisée**. Le test T03 prouve que la policy ferme ce piège. Plus largement, il faut tester ce que l'on ne veut pas autoriser, et pas seulement le cas nominal.

**6. Pourquoi retirer Scan lors de la restriction au dossier 001 ?**
Un Scan lit toute la table, toutes partitions confondues, et sa requête ne contient pas de valeur de clé de partition. `dynamodb:LeadingKeys` ne peut donc pas le contraindre. Conservé, il permettrait de lire le dossier `002` (ou serait autorisé par vacuité si `Null` n'était pas contrôlé). Le retirer applique le moindre privilège : `GetItem` et `Query` portent une clé et restent contrôlables (T15 refusé).

**7. Pourquoi un autre Allow peut-il élargir l'accès ?**
IAM fait l'**union** de toutes les policies applicables : inline, managées attachées, groupes, et éventuellement resource-based policies. Une requête refusée par les conditions de `TP2AFGAC` reste autorisée si **un autre** Allow la couvre, par exemple `AmazonDynamoDBReadOnlyAccess` attachée par un groupe. Seuls un Deny explicite, une SCP, une permissions boundary ou une session policy peuvent restreindre. C'est pourquoi les preuves `*-policies-utilisateur-*.txt` montrent qu'aucune autre policy n'est attachée. Pour garantir l'interdiction de `ssn` quoi qu'il arrive, on peut ajouter un `Deny` explicite avec `ForAnyValue:StringEquals` sur `ssn` et `internal_note`.

**8. Comment remplacer la clé technique par une identité temporaire en production ?**
Il faut supprimer la clé d'accès longue durée et utiliser un **rôle IAM** portant la même policy, avec des credentials STS temporaires et renouvelés automatiquement :
- application sur AWS : rôle d'instance EC2, rôle de tâche ECS, rôle d'exécution Lambda, IRSA ou Pod Identity sur EKS ;
- application hors AWS : IAM Roles Anywhere (certificat X.509) ou fédération OIDC (`AssumeRoleWithWebIdentity`, par exemple depuis un pipeline CI/CD) ;
- humains du support : IAM Identity Center (SSO, MFA) avec un permission set contenant la policy, et `aws sso login` / `aws login` côté CLI.

Il reste à compléter par une trust policy restrictive, une durée de session courte, CloudTrail pour tracer les accès et une revue périodique des habilitations.

## 8. Nettoyage

La clé a été désactivée puis supprimée, puis la policy inline, l'utilisateur et la table (sans sauvegarde finale). La suppression est confirmée par T21 et T22 (ressources introuvables). La session admin a été fermée (`aws logout`), puis le dossier `.secrets/` supprimé.

## 9. Conclusion

Le besoin du support est couvert avec le minimum de droits : lecture de trois attributs, puis d'un seul dossier. Chaque refus attendu a été démontré, et pas seulement les accès autorisés. Le TP montre que FGAC **autorise ou refuse des requêtes** et ne masque rien. La protection repose donc sur trois éléments : une policy fermée (contrôles `Null`, `Select`, Scan retiré), l'absence d'autre Allow, et une décision métier tracée avec une date de revue.

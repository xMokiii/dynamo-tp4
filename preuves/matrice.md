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

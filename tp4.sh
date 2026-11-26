#!/usr/bin/env bash
# TP4 - Limiter les données DynamoDB avec IAM FGAC (Nova Services)
# Exécute chaque vérification CLI du sujet et archive automatiquement les preuves
# dans preuves/ (commande exacte, horodatage UTC, code retour, sortie brute,
# résultat attendu / observé / verdict). Aucune clé d'accès n'est écrite dans preuves/.
#
# Usage : ./tp4.sh <etape>      (./tp4.sh aide pour la liste)
set -u

cd "$(dirname "$0")" || exit 1

# Terminal ouvert avant l'installation de la CLI : on ajoute son chemin par défaut
if ! command -v aws >/dev/null 2>&1 && [ -x "/c/Program Files/Amazon/AWSCLIV2/aws.exe" ]; then
  export PATH="/c/Program Files/Amazon/AWSCLIV2:$PATH"
fi
umask 077

# ---------- Environnement isolé (section 2 du sujet) ----------
# Sous Git Bash (Windows), aws.exe attend des chemins Windows : on convertit.
if command -v cygpath >/dev/null 2>&1; then BASE="$(cygpath -m "$PWD")"; else BASE="$PWD"; fi
mkdir -p .secrets preuves policies downloads
chmod 700 .secrets 2>/dev/null
export AWS_CONFIG_FILE="$BASE/.secrets/config"
export AWS_SHARED_CREDENTIALS_FILE="$BASE/.secrets/credentials"
export AWS_LOGIN_CACHE_DIRECTORY="$BASE/.secrets/login-cache"
export AWS_PAGER=""
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
unset AWS_PROFILE AWS_DEFAULT_PROFILE AWS_REGION AWS_DEFAULT_REGION

TP_TABLE="NovaUsersTP2A"
TP_READER="tp2a-dynamo-reader"
TP_POLICY="TP2AFGAC"
ENV_FILE="tp.env"            # contient seulement la région (pas un secret)
RESULTS="preuves/resultats.tsv"

[ -f "$ENV_FILE" ] && . "./$ENV_FILE"

need_region() {
  if [ -z "${TP_REGION:-}" ]; then
    printf 'Region du projet (ex. eu-west-3) : '
    read -r TP_REGION
    printf 'TP_REGION=%s\n' "$TP_REGION" > "$ENV_FILE"
  fi
}

account_id() {
  aws sts get-caller-identity --profile tp2a-admin --query Account --output text 2>/dev/null | tr -d '\r'
}

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# Affiche une commande lisible (arguments à espaces/caractères spéciaux entre apostrophes)
show_cmd() {
  local a out=""
  for a in "$@"; do
    if [[ "$a" =~ ^[A-Za-z0-9_./:=@-]+$ ]]; then out+="$a "; else out+="'$a' "; fi
  done
  echo "${out% }"
}

# ---------- Capture d'une preuve ----------
# run_test ID "Description" ATTENDU "Décision d'habilitation" -- commande...
# ATTENDU : AUTORISE | REFUSE | INTROUVABLE
run_test() {
  local id="$1" desc="$2" expected="$3" decision="$4"; shift 5
  local file="preuves/${id}.txt" out rc observed verdict leak=""
  out="$("$@" 2>&1)"; rc=$?
  out="$(printf '%s' "$out" | tr -d '\r')"

  if [ $rc -eq 0 ]; then
    observed="AUTORISE"
    # Contrôle de fuite : une lecture autorisée ne doit jamais contenir d'attribut sensible
    if printf '%s' "$out" | grep -qE '"(ssn|internal_note)"|FICTIF-|Demonstration interne'; then
      leak=" (FUITE: attribut sensible renvoyé)"
    fi
  elif printf '%s' "$out" | grep -qE 'AccessDenied|not authorized|UnauthorizedOperation'; then
    observed="REFUSE"
  elif [ $rc -eq 127 ]; then
    observed="ERREUR"
  elif printf '%s' "$out" | grep -qE 'ResourceNotFoundException|NoSuchEntity|Requested resource not found|cannot be found'; then
    observed="INTROUVABLE"
  else
    observed="ERREUR"
  fi

  if [ "$observed" = "$expected" ] && [ -z "$leak" ]; then verdict="CONFORME"; else verdict="NON CONFORME${leak}"; fi

  {
    echo "=== Preuve $id ==="
    echo "Test          : $desc"
    echo "Date (UTC)    : $(now)"
    echo "Région        : ${TP_REGION:-?}"
    echo "Attendu       : $expected"
    echo "Observé       : $observed (code retour $rc)"
    echo "Verdict       : $verdict"
    echo "Décision      : $decision"
    echo "--- Commande ---"
    show_cmd "$@"
    echo "--- Sortie brute ---"
    printf '%s\n' "$out"
  } > "$file"

  # Une seule ligne par ID dans la matrice (relancer un test remplace son résultat)
  touch "$RESULTS"
  awk -F'\t' -v id="$id" '$1 != id' "$RESULTS" > "$RESULTS.tmp" && mv "$RESULTS.tmp" "$RESULTS"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$id" "$desc" "$expected" "$observed" "$verdict" "$decision" "$file" >> "$RESULTS"

  printf '[%s] %-55s attendu=%-11s observé=%-11s %s\n' "$id" "$desc" "$expected" "$observed" "$verdict"
}

# Capture simple (sans verdict) pour les sorties d'information
capture() {
  local id="$1"; shift
  { echo "=== $id — $(now) ==="; show_cmd "$@"; echo "---"; "$@" 2>&1 | tr -d '\r'; } > "preuves/${id}.txt"
  cat "preuves/${id}.txt"
}

PROJ_OK=(--projection-expression '#i,#u,#e' --expression-attribute-names '{"#i":"id","#u":"username","#e":"email"}')

# ---------- Étapes ----------
step_outils() {   # Section 1
  {
    echo "=== 00 Outils — $(now) ==="
    aws --version 2>&1
    type -a aws 2>&1
    (python3 --version 2>/dev/null || python --version) 2>&1
  } | tr -d '\r' > preuves/00-outils.txt
  cat preuves/00-outils.txt
}

step_login() {    # Section 2
  need_region
  aws configure set region "$TP_REGION" --profile tp2a-admin
  aws configure set output json --profile tp2a-admin
  aws login --profile tp2a-admin
  capture 01-admin-identite aws sts get-caller-identity --profile tp2a-admin
  echo ">> Vérifie que l'Account ci-dessus = ID de compte affiché dans la console."
}

step_table() {    # Section 3 (après création console)
  need_region
  capture 02-table-describe aws dynamodb describe-table --table-name "$TP_TABLE" \
    --query 'Table.{Name:TableName,Status:TableStatus,Key:KeySchema,Billing:BillingModeSummary.BillingMode,Class:TableClassSummary.TableClass}' \
    --region "$TP_REGION" --profile tp2a-admin
  capture 03-admin-item-001 aws dynamodb get-item --table-name "$TP_TABLE" \
    --key '{"id":{"S":"001"}}' --consistent-read --region "$TP_REGION" --profile tp2a-admin
  capture 04-admin-item-002 aws dynamodb get-item --table-name "$TP_TABLE" \
    --key '{"id":{"S":"002"}}' --consistent-read --region "$TP_REGION" --profile tp2a-admin
}

step_reader_config() {   # Section 4 : saisie interactive de la clé (jamais dans preuves/)
  need_region
  aws configure --profile tp2a-reader
  aws configure set region "$TP_REGION" --profile tp2a-reader
  aws configure set output json --profile tp2a-reader
  chmod 600 .secrets/config .secrets/credentials 2>/dev/null
  echo "Clé enregistrée dans .secrets/ (ignoré par .gitignore)."
}

step_refus_initial() {   # Section 4 : identité authentifiée mais non habilitée
  need_region
  capture 05-reader-identite aws sts get-caller-identity --profile tp2a-reader
  capture 06-reader-permissions-initiales bash -c \
    "aws iam list-user-policies --user-name $TP_READER --profile tp2a-admin; aws iam list-attached-user-policies --user-name $TP_READER --profile tp2a-admin; aws iam list-groups-for-user --user-name $TP_READER --profile tp2a-admin"
  run_test T00 "Lecture sans aucune policy (projection id,username,email)" REFUSE \
    "Authentifié ≠ habilité : aucun Allow → refus implicite" -- \
    aws dynamodb get-item --table-name "$TP_TABLE" --key '{"id":{"S":"001"}}' "${PROJ_OK[@]}" \
    --region "$TP_REGION" --profile tp2a-reader
}

render_policy() {  # $1 = v1|v2
  need_region
  local acct; acct="$(account_id)"
  [ -z "$acct" ] && { echo "Impossible de lire l'ID de compte (session admin expirée ? ./tp4.sh login)"; exit 1; }
  sed -e "s/REGION/$TP_REGION/" -e "s/COMPTE/$acct/" "policies/TP2AFGAC-$1.template.json" > "policies/TP2AFGAC-$1.json"
  echo "---- policies/TP2AFGAC-$1.json (à coller dans IAM > Users > $TP_READER > Create inline policy > JSON, nom $TP_POLICY) ----"
  cat "policies/TP2AFGAC-$1.json"
}

prove_policy() {   # Preuve que la policy effective dans IAM = la version attendue
  local v="$1"
  capture "1${v#v}-policy-effective-$v" aws iam get-user-policy --user-name "$TP_READER" \
    --policy-name "$TP_POLICY" --profile tp2a-admin
  capture "1${v#v}-policies-utilisateur-$v" bash -c \
    "aws iam list-user-policies --user-name $TP_READER --profile tp2a-admin; aws iam list-attached-user-policies --user-name $TP_READER --profile tp2a-admin; aws iam list-groups-for-user --user-name $TP_READER --profile tp2a-admin"
}

step_tests_v1() {   # Sections 6 et 7
  need_region
  prove_policy v1
  run_test T01 "V1 GetItem 001 projection id,username,email" AUTORISE \
    "Attributs approuvés par le propriétaire → Allow (FGAC dynamodb:Attributes)" -- \
    aws dynamodb get-item --table-name "$TP_TABLE" --key '{"id":{"S":"001"}}' --consistent-read \
    "${PROJ_OK[@]}" --region "$TP_REGION" --profile tp2a-reader
  run_test T02 "V1 GetItem 001 projection id,ssn" REFUSE \
    "ssn hors liste blanche → ForAllValues faux → requête entière refusée" -- \
    aws dynamodb get-item --table-name "$TP_TABLE" --key '{"id":{"S":"001"}}' \
    --projection-expression '#i,#s' --expression-attribute-names '{"#i":"id","#s":"ssn"}' \
    --region "$TP_REGION" --profile tp2a-reader
  run_test T03 "V1 GetItem 001 sans projection (lecture complète)" REFUSE \
    "Pas de projection → dynamodb:Attributes absent → Null=false échoue → refus" -- \
    aws dynamodb get-item --table-name "$TP_TABLE" --key '{"id":{"S":"001"}}' \
    --region "$TP_REGION" --profile tp2a-reader
  run_test T04 "V1 Query id=001 projection autorisée" AUTORISE \
    "Query sur attributs approuvés → Allow" -- \
    aws dynamodb query --table-name "$TP_TABLE" --key-condition-expression '#i = :v' \
    --expression-attribute-names '{"#i":"id","#u":"username","#e":"email"}' \
    --expression-attribute-values '{":v":{"S":"001"}}' --projection-expression '#i,#u,#e' \
    --select SPECIFIC_ATTRIBUTES --consistent-read --region "$TP_REGION" --profile tp2a-reader
  run_test T05 "V1 Scan projection autorisée (001 et 002 visibles)" AUTORISE \
    "V1 limite les attributs, pas les personnes → les 2 dossiers sortent" -- \
    aws dynamodb scan --table-name "$TP_TABLE" "${PROJ_OK[@]}" \
    --select SPECIFIC_ATTRIBUTES --consistent-read --region "$TP_REGION" --profile tp2a-reader
  run_test T06 "V1 Scan --select ALL_ATTRIBUTES" REFUSE \
    "Select ≠ SPECIFIC_ATTRIBUTES et pas d'attributs → refus" -- \
    aws dynamodb scan --table-name "$TP_TABLE" --select ALL_ATTRIBUTES \
    --region "$TP_REGION" --profile tp2a-reader
  run_test T07 "V1 PutItem id=999 (écriture)" REFUSE \
    "Support = lecture seule, PutItem non accordé → refus implicite" -- \
    aws dynamodb put-item --table-name "$TP_TABLE" \
    --item '{"id":{"S":"999"},"username":{"S":"test-refus"}}' \
    --region "$TP_REGION" --profile tp2a-reader
  run_test T08 "V1 --query côté client sans projection (anti-pattern)" REFUSE \
    "--query filtre après réception : AWS voit une lecture complète → refus" -- \
    aws dynamodb get-item --table-name "$TP_TABLE" --key '{"id":{"S":"001"}}' \
    --query 'Item.{id:id,username:username,email:email}' \
    --region "$TP_REGION" --profile tp2a-reader
}

step_tests_v2() {   # Restriction au dossier 001 (dynamodb:LeadingKeys)
  need_region
  prove_policy v2
  run_test T11 "V2 GetItem 001 projection autorisée" AUTORISE \
    "Dossier 001 + attributs approuvés → Allow" -- \
    aws dynamodb get-item --table-name "$TP_TABLE" --key '{"id":{"S":"001"}}' --consistent-read \
    "${PROJ_OK[@]}" --region "$TP_REGION" --profile tp2a-reader
  run_test T12 "V2 GetItem 002 projection autorisée" REFUSE \
    "Clé 002 hors dynamodb:LeadingKeys → refus" -- \
    aws dynamodb get-item --table-name "$TP_TABLE" --key '{"id":{"S":"002"}}' --consistent-read \
    "${PROJ_OK[@]}" --region "$TP_REGION" --profile tp2a-reader
  run_test T13 "V2 Query id=001 projection autorisée" AUTORISE \
    "Query sur la partition 001 → Allow" -- \
    aws dynamodb query --table-name "$TP_TABLE" --key-condition-expression '#i = :v' \
    --expression-attribute-names '{"#i":"id","#u":"username","#e":"email"}' \
    --expression-attribute-values '{":v":{"S":"001"}}' --projection-expression '#i,#u,#e' \
    --select SPECIFIC_ATTRIBUTES --consistent-read --region "$TP_REGION" --profile tp2a-reader
  run_test T14 "V2 Query id=002 projection autorisée" REFUSE \
    "Partition 002 hors périmètre → refus" -- \
    aws dynamodb query --table-name "$TP_TABLE" --key-condition-expression '#i = :v' \
    --expression-attribute-names '{"#i":"id","#u":"username","#e":"email"}' \
    --expression-attribute-values '{":v":{"S":"002"}}' --projection-expression '#i,#u,#e' \
    --select SPECIFIC_ATTRIBUTES --consistent-read --region "$TP_REGION" --profile tp2a-reader
  run_test T15 "V2 Scan projection autorisée" REFUSE \
    "Scan retiré (il lit toutes les partitions, LeadingKeys inapplicable) → refus" -- \
    aws dynamodb scan --table-name "$TP_TABLE" "${PROJ_OK[@]}" \
    --select SPECIFIC_ATTRIBUTES --consistent-read --region "$TP_REGION" --profile tp2a-reader
  run_test T16 "V2 GetItem 001 projection id,ssn" REFUSE \
    "Bon dossier mais attribut sensible → refus (les 2 conditions doivent être vraies)" -- \
    aws dynamodb get-item --table-name "$TP_TABLE" --key '{"id":{"S":"001"}}' \
    --projection-expression '#i,#s' --expression-attribute-names '{"#i":"id","#s":"ssn"}' \
    --region "$TP_REGION" --profile tp2a-reader
  run_test T17 "V2 GetItem 001 sans projection" REFUSE \
    "Lecture complète toujours interdite → refus" -- \
    aws dynamodb get-item --table-name "$TP_TABLE" --key '{"id":{"S":"001"}}' \
    --region "$TP_REGION" --profile tp2a-reader
  run_test T18 "V2 PutItem id=999 (écriture)" REFUSE \
    "Toujours lecture seule → refus" -- \
    aws dynamodb put-item --table-name "$TP_TABLE" \
    --item '{"id":{"S":"999"},"username":{"S":"test-refus"}}' \
    --region "$TP_REGION" --profile tp2a-reader
  capture 19-admin-item-999-absent aws dynamodb get-item --table-name "$TP_TABLE" \
    --key '{"id":{"S":"999"}}' --consistent-read --region "$TP_REGION" --profile tp2a-admin
  echo ">> 19 : une sortie vide confirme qu'aucune écriture n'a eu lieu."
}

step_nettoyage() {   # Section 8 (après suppression console)
  need_region
  run_test T21 "Nettoyage : table NovaUsersTP2A supprimée" INTROUVABLE \
    "Données fictives supprimées, pas de sauvegarde finale" -- \
    aws dynamodb describe-table --table-name "$TP_TABLE" --region "$TP_REGION" --profile tp2a-admin
  run_test T22 "Nettoyage : utilisateur tp2a-dynamo-reader supprimé" INTROUVABLE \
    "Identité technique et clé révoquées (fin de besoin)" -- \
    aws iam get-user --user-name "$TP_READER" --profile tp2a-admin
  echo ">> Un REFUSE ici ne vaut PAS confirmation de suppression (cf. sujet)."
}

step_logout() {
  aws logout --profile tp2a-admin
  echo "Déconnecté. Tu peux supprimer le dossier .secrets/ (rm -rf .secrets)."
}

step_matrice() {
  [ -f "$RESULTS" ] || { echo "Aucun résultat."; exit 1; }
  {
    echo "| ID | Test | Attendu | Observé | Verdict | Décision d'habilitation | Preuve |"
    echo "|---|---|---|---|---|---|---|"
    sort "$RESULTS" | awk -F'\t' '{printf "| %s | %s | %s | %s | **%s** | %s | [%s](%s) |\n",$1,$2,$3,$4,$5,$6,$7,$7}'
  } > preuves/matrice.md
  # Injection dans le compte rendu entre les marqueurs
  awk 'BEGIN{skip=0}
       /<!-- MATRICE:DEBUT -->/{print; while((getline l < "preuves/matrice.md")>0){print l}; skip=1; next}
       /<!-- MATRICE:FIN -->/{skip=0}
       !skip{print}' COMPTE-RENDU.md > COMPTE-RENDU.md.tmp && mv COMPTE-RENDU.md.tmp COMPTE-RENDU.md
  cat preuves/matrice.md
  local nok; nok=$(awk -F'\t' '$5!="CONFORME"' "$RESULTS" | wc -l)
  echo; echo "Tests : $(wc -l < "$RESULTS") — non conformes : $nok"
}

case "${1:-aide}" in
  outils)         step_outils ;;
  login)          step_login ;;
  table)          step_table ;;
  reader-config)  step_reader_config ;;
  refus-initial)  step_refus_initial ;;
  policy-v1)      render_policy v1 ;;
  tests-v1)       step_tests_v1 ;;
  policy-v2)      render_policy v2 ;;
  tests-v2)       step_tests_v2 ;;
  nettoyage)      step_nettoyage ;;
  logout)         step_logout ;;
  matrice)        step_matrice ;;
  *) cat <<'EOF'
Étapes, dans l'ordre (voir GUIDE.md) :
  outils         §1  versions AWS CLI / Python
  login          §2  aws login admin + preuve d'identité
  table          §3  (après création console) describe-table + items 001/002
  reader-config  §4  saisie de la clé du reader (reste dans .secrets/)
  refus-initial  §4  STS ok + DynamoDB refusé (T00)
  policy-v1      §5  génère policies/TP2AFGAC-v1.json à coller dans IAM
  tests-v1       §6-7 preuve de policy effective + tests T01-T08
  policy-v2          génère policies/TP2AFGAC-v2.json (dossier 001, sans Scan)
  tests-v2           tests T11-T18
  nettoyage      §8  (après suppression console) T21-T22
  logout         §8  fermeture de session
  matrice        §9  génère preuves/matrice.md et l'injecte dans COMPTE-RENDU.md
EOF
  ;;
esac

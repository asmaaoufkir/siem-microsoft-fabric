#!/usr/bin/env bash
# Démos courtes, lisibles dans un terminal de 60 colonnes.
# Elles envoient de vraies requêtes KQL (REST Kusto) à l'émulateur local, où tourne
# le même code KQL que dans l'Eventhouse Fabric (base remplie par tests/test_siem.py).
set -euo pipefail

KUSTO_URL="${KUSTO_URL:-http://127.0.0.1:8089}"
KUSTO_DB="${KUSTO_DB:-soc}"

kql() {
    curl -sf -X POST "$KUSTO_URL/v1/rest/query" -H 'Content-Type: application/json' \
        -d "$(jq -n --arg db "$KUSTO_DB" --arg csl "$1" '{db: $db, csl: $csl}')" \
        || { echo "Émulateur Kusto injoignable ($KUSTO_URL) : make emulateur puis make donnees"; exit 1; }
}
rows() { jq -r '.Tables[0].Rows[] | @tsv'; }

alertes() {
    echo "Alertes par règle (MITRE ATT&CK)"
    echo "------------------------------------------------"
    printf "%-5s %-10s %8s %10s\n" "Règle" "Technique" "Alertes" "Critiques"
    kql 'Alerts | summarize Alertes = count(), Critiques = countif(Severity == "Critical") by RuleId, TechniqueId
         | order by RuleId asc' \
        | rows | while IFS=$'\t' read -r rule tech n crit; do
            printf "%-5s %-10s %8s %10s\n" "$rule" "$tech" "$n" "$crit"
        done
    echo "------------------------------------------------"
    kql 'Alerts | summarize n = count(), c = countif(Severity == "Critical")' \
        | rows | while IFS=$'\t' read -r n c; do echo "Total : $n alertes, dont $c critiques"; done
}

qualite() {
    echo "Précision par règle (attaques simulées étiquetées)"
    echo "------------------------------------------------"
    kql 'detection_quality() | order by RuleId asc | project RuleId, EventsFired, FalsePositives, PrecisionPct' \
        | rows | while IFS=$'\t' read -r rule n fp pct; do
            printf "%-5s %4s événements  %2s faux positif  %5s %%\n" "$rule" "$n" "$fp" "$pct"
        done
    echo "------------------------------------------------"
    kql 'kill_chain_coverage() | summarize Etapes = count(), Detectees = countif(Covered > 0)' \
        | rows | while IFS=$'\t' read -r total ok; do echo "Kill chain : $ok étapes détectées sur $total"; done
}

chronologie() {
    echo "Kill chain simulée : étape, début (UTC), règles"
    echo "------------------------------------------------"
    kql 'let kc = SecurityEvents | where tostring(Labels.scenario) == "kill_chain"
             | project EventId, Stage = tostring(Labels.stage), TimeGenerated;
         let fired = Alerts | mv-expand EventId = EventIds to typeof(string) | join kind=inner kc on EventId
             | summarize Rules = strcat_array(array_sort_asc(make_set(RuleId)), ",") by Stage;
         kc | summarize Debut = min(TimeGenerated) by Stage
            | lookup kind=leftouter fired on Stage
            | order by Stage asc
            | project Stage, Heure = format_datetime(Debut, "HH:mm"), Rules = coalesce(Rules, "-")' \
        | rows | while IFS=$'\t' read -r stage h rules; do
            printf "%-24s %5s  %s\n" "$stage" "$h" "$rules"
        done
}

incidents() {
    echo "Des alertes aux incidents (corrélation KQL)"
    echo "------------------------------------------------"
    printf "%-16s %-10s %7s %8s\n" "Entité" "Gravité" "Alertes" "Tactiques"
    kql 'incidents() | order by AlertCount desc, Tactics desc | take 8
         | project IncidentEntity, Severity, AlertCount, Tactics' \
        | rows | while IFS=$'\t' read -r ent sev n t; do
            printf "%-15s %-9s %7s %8s\n" "$ent" "$sev" "$n" "$t"
        done
    echo "------------------------------------------------"
    kql 'let a = toscalar(Alerts | count); incidents()
         | summarize n = count(), c = countif(Severity == "Critical") | extend a = a' \
        | rows | while IFS=$'\t' read -r n c a; do echo "$a alertes -> $n incidents, dont $c critiques"; done
}

risque() {
    echo "Score de risque par entité (risk-based alerting)"
    echo "------------------------------------------------"
    printf "%-15s %6s %-9s %7s %5s\n" "Entité" "Score" "Niveau" "Règles" "Crit."
    kql 'entity_risk(2d) | top 6 by RiskIndex desc | project Entity, RiskIndex, RiskLevel, Rules, Criticality' \
        | rows | while IFS=$'\t' read -r ent score lvl rules crit; do
            printf "%-14s %6s %-9s %6s %5s\n" "$ent" "${score%.*}" "$lvl" "$rules" "$crit"
        done
    echo "------------------------------------------------"
    echo "Score = risque des règles, pondéré par l'actif"
}

mitre() {
    echo "Alertes par tactique MITRE ATT&CK"
    echo "------------------------------------------------"
    printf "%-22s %8s %8s\n" "Tactique" "Alertes" "Règles"
    kql 'Alerts | summarize Alertes = count(), Regles = dcount(RuleId) by TacticName | order by Alertes desc' \
        | rows | while IFS=$'\t' read -r tac n r; do printf "%-22s %8s %7s\n" "$tac" "$n" "$r"; done
    echo "------------------------------------------------"
    kql 'Alerts | summarize t = dcount(TacticName), k = dcount(TechniqueId)' \
        | rows | while IFS=$'\t' read -r t k; do echo "$t tactiques, $k techniques couvertes"; done
}

sante() {
    echo "Santé des sources (dernières 24 h)"
    echo "------------------------------------------------"
    printf "%-17s %9s %7s %7s %-8s\n" "Source" "Événts" "Rejets" "Rejet%" "État"
    kql 'source_health() | order by SourceType asc
         | project SourceType, Events24h, ParseErrors24h, ParseErrorPct, Health' \
        | rows | while IFS=$'\t' read -r src n err pct h; do
            printf "%-17s %7s %7s %7s %-7s\n" "$src" "$n" "$err" "$pct" "$h"
        done
    echo "------------------------------------------------"
    echo "Silent = plus de 15 min sans nouveau log"
}

anomalies() {
    echo "Pics d'échecs de connexion (sans seuil fixe)"
    echo "------------------------------------------------"
    printf "%-6s %-17s %8s %9s\n" "Heure" "Source" "Échecs" "Normale"
    kql 'auth_failure_anomalies(1d)
         | mv-expand TimeGenerated to typeof(datetime), Failures to typeof(long), Anomaly to typeof(int), Baseline to typeof(double)
         | where Anomaly > 0 | order by Failures desc | take 8 | order by TimeGenerated asc
         | project Heure = format_datetime(TimeGenerated, "HH:mm"), SourceType, Failures, Baseline = round(Baseline, 1)' \
        | rows | while IFS=$'\t' read -r h src n b; do printf "%-6s %-17s %7s %9s\n" "$h" "$src" "$n" "$b"; done
    echo "------------------------------------------------"
    echo "series_decompose_anomalies : la normale est apprise"
}

mgmt() {
    curl -sf -X POST "$KUSTO_URL/v1/rest/mgmt" -H 'Content-Type: application/json' \
        -d "$(jq -n --arg db "$KUSTO_DB" --arg csl "$1" '{db: $db, csl: $csl}')" \
        || { echo "Commande refusée par Kusto : ${1:0:60}"; exit 1; }
}
policy() { mgmt "$1" | jq -r '.Tables[0].Rows[0][2] | fromjson'; }

politiques() {
    echo "Réglages d'ingestion de l'Eventhouse"
    echo "------------------------------------------------"
    policy '.show table bronze_raw policy streamingingestion' \
        | jq -r '"bronze_raw  streaming : " + (if .IsEnabled then "activé" else "désactivé" end)'
    policy '.show table bronze_raw policy ingestionbatching' \
        | jq -r '"bronze_raw  lots      : " + (.MaximumBatchingTimeSpan | split(":") | (.[1] | tonumber) * 60 + (.[2] | tonumber) | tostring) + " s"'
    policy '.show table SecurityEvents policy update' \
        | jq -r '.[0] | "SecurityEvents <- " + .Query + " (" + .Source + ")"'
    policy '.show table parse_errors policy update' \
        | jq -r '.[0] | "parse_errors   <- " + .Query + " (" + .Source + ")"'
    echo "------------------------------------------------"
    echo "Rétention :"
    for t in bronze_raw SecurityEvents Alerts; do
        policy ".show table $t policy retention" \
            | jq -r --arg t "$t" '"  " + ($t + "               ")[0:15] + (.SoftDeletePeriod | split(".")[0]) + " jours"'
    done
}

parsing() {
    echo "Un log brut (bronze_raw)"
    echo "------------------------------------------------"
    local out
    out=$(kql 'let b = bronze_raw | where SourceType == "linux_sshd" and Raw has "Failed password" | project CollectedAt, Raw;
         SecurityEvents | where SourceType == "linux_sshd" and EventResult == "Failure" and isnotempty(SrcCountry)
         | join kind=inner b on CollectedAt | top 1 by CollectedAt asc
         | project Raw, EventCategory, EventResult, SrcIpAddr, SrcCountry, TargetUsername, DvcHostname, TechniqueId, TacticName' | rows)
    IFS=$'\t' read -r raw cat res ip pays user host tech tac <<< "$out"
    echo "$raw" | fold -s -w 48
    echo "------------------------------------------------"
    echo "Le même log, normalisé (SecurityEvents)"
    printf "%-15s %s\n" "EventCategory" "$cat" "EventResult" "$res" "SrcIpAddr" "$ip" "SrcCountry" "$pays" \
        "TargetUsername" "$user" "DvcHostname" "$host" "TechniqueId" "$tech" "TacticName" "$tac"
}

rejets() {
    echo "Bronze -> silver : aucun log perdu"
    echo "------------------------------------------------"
    printf "%-17s %7s %8s %7s\n" "Source" "Brutes" "Propres" "Rejets"
    kql 'bronze_raw | summarize Brutes = count() by SourceType
         | lookup (SecurityEvents | summarize Propres = count() by SourceType) on SourceType
         | lookup kind=leftouter (parse_errors | summarize Rejets = count() by SourceType) on SourceType
         | order by SourceType asc | project SourceType, Brutes, Propres, Rejets = coalesce(Rejets, 0)' \
        | rows | while IFS=$'\t' read -r src b p r; do printf "%-17s %7s %8s %7s\n" "$src" "$b" "$p" "$r"; done
    echo "------------------------------------------------"
    echo "Exemple de rejet (table parse_errors) :"
    kql 'parse_errors | where SourceType == "linux_sshd" | top 1 by CollectedAt asc | project Raw' | rows | fold -s -w 48
}

cti() {
    echo "Threat intel : indicateurs chargés"
    echo "------------------------------------------------"
    printf "%-16s %-10s %11s\n" "Flux" "Confiance" "Indicateurs"
    kql 'ThreatIntel | summarize n = count() by Feed, Confidence | order by Feed asc, n asc' \
        | rows | while IFS=$'\t' read -r f c n; do printf "%-16s %-10s %11s\n" "$f" "$c" "$n"; done
    echo "------------------------------------------------"
    kql 'Alerts | where RuleId == "R11" | count' | rows | while read -r n; do
        echo "R11 (High et Medium seulement) : $n alertes"; done
    printf "%-16s %-15s %10s\n" "IP" "Flux" "Événements"
    kql 'Alerts | where RuleId == "R11" | top 5 by EventCount desc
         | project Entity, tostring(Evidence.feed), EventCount' \
        | rows | while IFS=$'\t' read -r ip f n; do printf "%-16s %-15s %10s\n" "$ip" "$f" "$n"; done
}

exceptions() {
    local ip asof reason="démo : IP de mises à jour, faux positif du flux"
    mgmt '.set-or-replace ThreatIntel <| ThreatIntel | where Feed != "flux-demo"' > /dev/null
    mgmt '.set-or-replace Allowlist <| Allowlist | where Reason !startswith "démo"' > /dev/null
    IFS=$'\t' read -r ip asof <<< "$(kql 'SecurityEvents | where NetworkDirection == "Outbound"
         | join kind=leftanti ThreatIntel on $left.DstIpAddr == $right.Indicator
         | summarize n = count(), Dernier = max(TimeGenerated) by DstIpAddr | top 1 by n desc
         | project DstIpAddr, AsOf = format_datetime(Dernier + 1m, "yyyy-MM-dd HH:mm:ss")' | rows)"
    local count="new_alerts(datetime($asof)) | where RuleId == \"R11\" and Entity == \"$ip\" | count"
    echo "Un flux CTI signale par erreur $ip"
    echo "------------------------------------------------"
    mgmt ".set-or-append ThreatIntel <| print Indicator = \"$ip\", Feed = \"flux-demo\", Confidence = \"High\"" > /dev/null
    kql "$count" | rows | while read -r n; do echo "Sans exception  : $n alerte R11"; done
    echo "------------------------------------------------"
    echo "Exception ajoutée (table Allowlist) :"
    mgmt ".set-or-append Allowlist <| print RuleId = \"R11\", Entity = \"$ip\", Reason = \"$reason\", ExpiresAt = now() + 30d" > /dev/null
    kql "Allowlist | where Entity == \"$ip\" | project RuleId, Entity, Fin = format_datetime(ExpiresAt, \"dd/MM/yyyy\")" \
        | rows | while IFS=$'\t' read -r r e f; do echo "  $r  $e  jusqu'au $f"; done
    kql "$count" | rows | while read -r n; do echo "Avec exception  : $n alerte R11"; done
    mgmt '.set-or-replace ThreatIntel <| ThreatIntel | where Feed != "flux-demo"' > /dev/null
    mgmt '.set-or-replace Allowlist <| Allowlist | where Reason !startswith "démo"' > /dev/null
    echo "------------------------------------------------"
    echo "Démo nettoyée : flux et exception retirés"
}

triage() {
    mgmt '.set-or-replace AlertTriage <| AlertTriage | where Analyst != "a.analyste"' > /dev/null
    local id rule ent
    IFS=$'\t' read -r id rule ent <<< "$(kql 'Alerts | where Severity == "Critical" and DvcHostname == "ws-hr-03"
         | join kind=leftanti AlertTriage on AlertId | top 1 by AlertTime asc | project AlertId, RuleId, DvcHostname' | rows)"
    echo "Qualifier une alerte (table AlertTriage)"
    echo "------------------------------------------------"
    echo "Alerte $rule sur $ent (id ${id:0:10}…)"
    mgmt ".set-or-append AlertTriage <| print AlertId = \"$id\", UpdatedAt = now() - 20m, Status = \"InProgress\", Analyst = \"a.analyste\", Verdict = \"\", Comment = \"Prise en charge\"" > /dev/null
    mgmt ".set-or-append AlertTriage <| print AlertId = \"$id\", UpdatedAt = now(), Status = \"Closed\", Analyst = \"a.analyste\", Verdict = \"TruePositive\", Comment = \"Poste isolé, compte désactivé\"" > /dev/null
    echo "Historique :"
    kql "AlertTriage | where AlertId == \"$id\" | order by UpdatedAt asc
         | project H = format_datetime(UpdatedAt, \"HH:mm\"), Status, Verdict = coalesce(Verdict, \"\")" \
        | rows | while IFS=$'\t' read -r h s v; do printf "  %s  %-11s %s\n" "$h" "$s" "$v"; done
    echo "------------------------------------------------"
    echo "Statuts des alertes (le dernier état fait foi) :"
    kql 'alerts_enriched() | summarize n = count() by Status | order by n desc' \
        | rows | while IFS=$'\t' read -r s n; do printf "  %-11s %4s\n" "$s" "$n"; done
}

delais() {
    echo "Délai de détection par gravité (minutes)"
    echo "------------------------------------------------"
    printf "%-10s %7s %7s %8s %6s\n" "Gravité" "Alertes" "Moyen" "Médian" "Max"
    kql 'alerts_enriched() | summarize n = count(), a = round(avg(DetectionDelayMin), 1),
             m = round(percentile(DetectionDelayMin, 50), 1), x = round(max(DetectionDelayMin), 1),
             o = max(case(Severity == "Critical", 3, Severity == "High", 2, 1)) by Severity
         | order by o desc | project Severity, n, a, m, x' \
        | rows | while IFS=$'\t' read -r s n a m x; do printf "%-9s %7s %7s %7s %6s\n" "$s" "$n" "$a" "$m" "$x"; done
    echo "------------------------------------------------"
    kql 'alerts_enriched() | summarize round(avg(DetectionDelayMin), 1)' | rows \
        | while read -r a; do echo "Moyenne, toutes alertes : $a min"; done
    echo "Délai = première trace -> alerte"
}

case "${1:-}" in
    alertes|qualite|chronologie|incidents|risque|mitre|sante|anomalies|politiques|parsing|rejets|cti|exceptions|triage|delais) "$1" ;;
    *) echo "usage: scripts/demo.sh <démo> (voir make help)"; exit 2 ;;
esac

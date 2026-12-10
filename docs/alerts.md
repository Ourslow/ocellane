# Alertes Ocellane

## Alertes Grafana configurées

Fichier : `grafana/provisioning/alerting/rules.yaml` (dossier Grafana « Ocellane »).

| Alerte | Seuil | Source |
|--------|-------|--------|
| CPU > 90% | 2 min | Prometheus (node-exporter) |
| RAM > 90% | 2 min | Prometheus (node-exporter) |
| Disk / > 85% | 5 min | Prometheus (node-exporter) |
| Suricata — Pic d'alertes | > 50 alertes/min en moyenne sur 5 min, pendant 2 min | index `suricata-*` |
| Trafic réseau — Anomalie de volume | dernier pas de 5 min > 3x la moyenne de l'heure (et > 200 connexions), pendant 5 min | index `zeek-*` |
| Zeek — Scan de ports | au moins 1 notice en 5 min (> 50 ports distincts en 60 s depuis une IP) | `notice.log` |
| Zeek — Domaines DNS à forte entropie | > 10 notices en 10 min (entropie > 3,5) | `notice.log` |
| Zeek — Mouvement latéral | au moins 1 notice en 5 min (SMB, RDP, DCE/RPC, WinRM vers plusieurs hôtes internes) | `notice.log` |
| Zeek — Certificat TLS | au moins 1 notice en 15 min (certificat expiré ou à moins de 30 jours) | `notice.log` |

Contrôle : Grafana → Alerting → Alert rules, colonne *Health* à `ok` pour chaque règle.

### Blocage automatique (AutoBlock)

Aucune règle fournie ne déclenche de blocage. Pour qu'une règle bloque une adresse :

1. sa requête est groupée par adresse source, de sorte que l'alerte porte un label `src_ip` ;
2. la règle porte le label `autoblock: "true"` (route dédiée de `notification_policies.yaml`) ;
3. AutoBlock est actif (profil `blocking`), en mode réel (`AUTOBLOCK_DRY_RUN=false`) avec
   `AUTOBLOCK_WEBHOOK_SECRET` défini.

AutoBlock ne lit que les champs explicites de l'alerte (`src_ip`, `source_ip`, `ip`,
`attacker_ip`), jamais une adresse citée dans un texte, et ne bloque aucune adresse de
`AUTOBLOCK_ALLOWLIST` (adresses ou réseaux CIDR).

## Vérifier une alerte

Sur les pages *Alertes IDS* et *Incidents*, la loupe d'une alerte ouvre ses preuves :

- le flux Zeek correspondant (Community ID) et les autres journaux de la même connexion :
  DNS, HTTP, TLS, fichiers, notices ;
- les alertes des autres moteurs sur ce flux ;
- l'activité entre les deux hôtes sur ± 5 minutes : nombre de connexions, volume, alertes ;
- les paquets : la vue des sessions et le PCAP de la fenêtre à télécharger, si la capture
  complète est active (option `arkime`, voir [profils](profils.md)).

Une alerte Snort n'a pas de Community ID : la recherche part alors de la paire d'adresses et de
l'heure. Le détail d'un incident propose aussi ses sessions et son PCAP, des sources vers les
destinations de l'incident, de 5 minutes avant la première alerte à 5 minutes après la dernière.
Même chose par API : `GET /api/evidence?cid=…` ou `?src=…&dst=…&ts=…`.

L'édition Pro exporte ces preuves en un fichier signé, à transmettre ou à joindre à un ticket :
voir [Dossier de preuves](dossier-preuves.md).

## Tester les alertes

### 1. Scan de ports (nmap)
```bash
nmap -sS -p 1-1000 <IP_CIBLE>
```

### 2. DGA simulé (dig en boucle)
```bash
for domain in xkjhqpwmzr vjkqplxnbt rnmxqjzpvl hqzwxpnrjm; do
  dig ${domain}.com @8.8.8.8
done
```

### 3. Pic de trafic
```bash
# Rejouer un PCAP volumineux en boucle
for i in {1..10}; do
  docker exec -it ocellane-zeek zeek -r /pcap/large-capture.pcap local
done
```

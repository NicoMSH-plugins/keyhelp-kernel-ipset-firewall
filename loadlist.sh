#!/usr/bin/bash

FEEDS_JSON="/home/keyhelp/www/keyhelp/dashboard-layout/firewall-feeds/firewall_feeds.json"
TMP_FEED="/root/banip/tmp_feed_download.txt"
CLEAN_FILE="/root/banip/clean_combined.txt"
WHITELIST_DEL_FILE="/root/banip/whitelist_del.txt"
FEED_DEL_FILE="/root/banip/feed_removed_del.txt"
SET_NAME="f2b-iplistblock"

# WICHTIG: timeout 604800 aktiviert die automatische Löschung nach genau 7 Tagen (604800 Sekunden)
/usr/sbin/ipset create "$SET_NAME" hash:net maxelem 1000000 timeout 604800 -exist 2>/dev/null

echo "$(date "+%Y-%m-%d %H:%M:%S") - Starte Import der Blocklisten (Einzel-IPs & Netze)..."

> "$CLEAN_FILE"
> "$WHITELIST_DEL_FILE"
> "$FEED_DEL_FILE"

# --- WICHTIG: Lokale DHCP-Broadcasts des Hosters erlauben ---
if ! /usr/sbin/iptables -C INPUT -p udp --sport 67 --dport 68 -j ACCEPT 2>/dev/null; then
    /usr/sbin/iptables -I INPUT 1 -p udp --sport 67 --dport 68 -j ACCEPT
fi
if ! /usr/sbin/iptables -C INPUT -p udp --sport 68 --dport 67 -j ACCEPT 2>/dev/null; then
    /usr/sbin/iptables -I INPUT 1 -p udp --sport 68 --dport 67 -j ACCEPT
fi

# --- Automatisch prüfen, ob iptables-Regel für das IPSet greift, sonst anlegen ---
if ! /usr/sbin/iptables -C INPUT -m set --match-set "$SET_NAME" src -j DROP 2>/dev/null; then
    /usr/sbin/iptables -I INPUT -m set --match-set "$SET_NAME" src -j DROP
fi

# 1. Feeds & Whitelist aus firewall_feeds.json verarbeiten (inkl. Fallback auf Standard-Listen)
/usr/bin/python3 - << 'PYEOF'
import datetime, ipaddress, json, os, re, urllib.request

feeds_path = "/home/keyhelp/www/keyhelp/dashboard-layout/firewall-feeds/firewall_feeds.json"
clean_path = "/root/banip/clean_combined.txt"
wl_del_path = "/root/banip/whitelist_del.txt"
feed_del_path = "/root/banip/feed_removed_del.txt"
state_path = "/root/banip/feed_entries_state.json"

default_data = {
    "feeds": [
        {
            "id": "abuseipdb-s100-3d",
            "name": "AbuseIPDB (s100-3d)",
            "url": "https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/refs/heads/main/abuseipdb-s100-3d.ipv4",
            "type": "ip",
            "builtin": True,
            "enabled": True,
            "entries": None,
            "updated": None,
            "status": "pending"
        },
        {
            "id": "firehol-level1",
            "name": "FireHOL Level 1",
            "url": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
            "type": "net",
            "builtin": True,
            "enabled": True,
            "entries": None,
            "updated": None,
            "status": "pending"
        }
    ],
    "whitelist": []
}

if os.path.isfile(feeds_path):
    try:
        with open(feeds_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or not isinstance(data.get("feeds"), list):
            data = default_data
    except Exception:
        data = default_data
else:
    data = default_data

if not isinstance(data.get("whitelist"), list):
    data["whitelist"] = []

prev_state = {}
if os.path.isfile(state_path):
    try:
        with open(state_path, "r", encoding="utf-8") as sf:
            loaded_state = json.load(sf)
        if isinstance(loaded_state, dict):
            prev_state = loaded_state
    except Exception:
        prev_state = {}

ip_cidr_re = re.compile(r"^([0-9]{1,3}\.){3}[0-9]{1,3}(/([0-9]|[1-2][0-9]|3[0-2]))?$")
private_re = re.compile(r"^(127\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)")

whitelist_nets = []
whitelist_raw_targets = []
for witem in data["whitelist"]:
    if not isinstance(witem, dict) or not witem.get("enabled", True):
        continue
    target = str(witem.get("target", "")).strip()
    if not target:
        continue
    try:
        net = ipaddress.ip_network(target, strict=False)
        if net.version == 4:
            whitelist_nets.append(net)
            whitelist_raw_targets.append(target)
    except ValueError:
        pass

def is_whitelisted(token_str: str) -> bool:
    if not whitelist_nets:
        return False
    try:
        cand = ipaddress.ip_network(token_str, strict=False)
        return any(cand.overlaps(wnet) for wnet in whitelist_nets)
    except ValueError:
        return False

with open(wl_del_path, "w", encoding="utf-8") as wf:
    for wt in whitelist_raw_targets:
        wf.write(wt + "\n")

seen_entries = set()
unique_entries = []
active_feed_tokens = {}
raw_valid_count = 0
duplicate_count = 0
whitelisted_skipped = 0
now_str = datetime.datetime.now().strftime("%d.%m.%Y %H:%M")

for feed in data["feeds"]:
    if not isinstance(feed, dict):
        continue
    url = str(feed.get("url", "")).strip()
    name = str(feed.get("name", url)).strip()
    if not url:
        continue
    if not feed.get("enabled", True):
        print(f"   -> Übersprungen (deaktiviert): {name}")
        continue

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "KeyHelp-IPSet-Firewall/1.0"})
        with urllib.request.urlopen(req, timeout=25) as resp:
            raw_text = resp.read().decode("utf-8", errors="ignore")

        count = 0
        this_feed_set = set()
        for line in raw_text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            token = line.split()[0]
            if ip_cidr_re.match(token) and not private_re.match(token):
                if is_whitelisted(token):
                    whitelisted_skipped += 1
                    continue
                count += 1
                raw_valid_count += 1
                this_feed_set.add(token)
                if token not in seen_entries:
                    seen_entries.add(token)
                    unique_entries.append(token)
                else:
                    duplicate_count += 1

        active_feed_tokens[url] = sorted(this_feed_set)
        feed["entries"] = count
        feed["updated"] = now_str
        feed["status"] = "ok"
        print(f"   -> Feed geladen: {name} ({count} Einträge)")
    except Exception as exc:
        # Bei Download-Fehler alten Stand behalten, falls vorhanden
        if isinstance(prev_state.get(url), list) and prev_state[url]:
            active_feed_tokens[url] = prev_state[url]
            for token in prev_state[url]:
                if token not in seen_entries:
                    seen_entries.add(token)
                    unique_entries.append(token)
        feed["status"] = f"error: {exc}"
        print(f"   -> FEHLER bei Feed {name}: {exc}")

# Einträge ermitteln, die früher in deaktivierten/entfernten Feeds waren, jetzt aber nirgends mehr aktiv sind
stale_candidates = set()
for old_url, old_tokens in prev_state.items():
    if old_url not in active_feed_tokens and isinstance(old_tokens, list):
        stale_candidates.update(old_tokens)

stale_to_remove = sorted(t for t in stale_candidates if t not in seen_entries and not is_whitelisted(t))

with open(feed_del_path, "w", encoding="utf-8") as ff:
    for item in stale_to_remove:
        ff.write(item + "\n")

if stale_to_remove:
    print(f"   -> Entferne {len(stale_to_remove)} Einträge aus entfernten/deaktivierten Feeds...")

try:
    with open(state_path, "w", encoding="utf-8") as sf:
        json.dump(active_feed_tokens, sf, ensure_ascii=False)
    os.chmod(state_path, 0o600)
except Exception as exc:
    print(f"   -> Hinweis: Konnte {state_path} nicht schreiben: {exc}")

with open(clean_path, "w", encoding="utf-8") as out:
    for entry in unique_entries:
        out.write(entry + "\n")

print(f"   -> Gültige Einträge gesamt: {raw_valid_count} | Duplikate entfernt: {duplicate_count} | Whitelist übersprungen: {whitelisted_skipped} | Einzigartig: {len(unique_entries)}")

stats_path = "/home/keyhelp/www/keyhelp/dashboard-layout/firewall-feeds/loadlist_last_run.json"
last_run_stats = {
    "updated": datetime.datetime.now().strftime("%d.%m.%Y %H:%M:%S"),
    "valid_total": raw_valid_count,
    "duplicates_removed": duplicate_count,
    "whitelisted_skipped": whitelisted_skipped,
    "unique_total": len(unique_entries),
    "newly_added": 0,
    "skipped_existing": 0,
    "kernel_total": 0
}
try:
    with open(stats_path, "w", encoding="utf-8") as sf:
        json.dump(last_run_stats, sf, indent=2, ensure_ascii=False)
        sf.write("\n")
    os.chmod(stats_path, 0o640)
    try:
        import pwd, grp
        uid = pwd.getpwnam("keyhelp").pw_uid
        gid = grp.getgrnam("keyhelp").gr_gid
        os.chown(stats_path, uid, gid)
    except Exception:
        pass
except Exception as exc:
    print(f"   -> Hinweis: Konnte {stats_path} nicht schreiben: {exc}")

os.makedirs(os.path.dirname(feeds_path), exist_ok=True)
data["updated_at"] = datetime.datetime.now().astimezone().isoformat()
try:
    with open(feeds_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.chmod(feeds_path, 0o640)
    try:
        import pwd, grp
        uid = pwd.getpwnam("keyhelp").pw_uid
        gid = grp.getgrnam("keyhelp").gr_gid
        os.chown(feeds_path, uid, gid)
    except Exception:
        pass
except Exception as exc:
    print(f"   -> Hinweis: Konnte {feeds_path} nicht aktualisieren: {exc}")
PYEOF

# 2. IPSet im Kernel befüllen & Whitelist-/entfernte Feed-Einträge löschen
if /usr/sbin/ipset list "$SET_NAME" >/dev/null 2>&1; then
    if [[ -s "$FEED_DEL_FILE" ]]; then
        while IFS= read -r rem_entry; do
            [[ -n "$rem_entry" ]] && /usr/sbin/ipset del "$SET_NAME" "$rem_entry" 2>/dev/null || true
        done < "$FEED_DEL_FILE"
    fi

    if [[ -s "$WHITELIST_DEL_FILE" ]]; then
        while IFS= read -r wl_entry; do
            [[ -n "$wl_entry" ]] && /usr/sbin/ipset del "$SET_NAME" "$wl_entry" 2>/dev/null || true
        done < "$WHITELIST_DEL_FILE"
    fi

    COUNT_BEFORE=$(/usr/sbin/ipset list "$SET_NAME" 2>/dev/null | grep "Number of entries:" | awk '{print $4}')
    [[ -z "$COUNT_BEFORE" ]] && COUNT_BEFORE=0

    TOTAL_IN_FILE=$(/usr/bin/wc -l < "$CLEAN_FILE")

    if [[ "$TOTAL_IN_FILE" -gt 0 ]]; then
        /usr/bin/sed -i "s/^/add $SET_NAME /" "$CLEAN_FILE"
        /usr/sbin/ipset restore -! < "$CLEAN_FILE"
    fi

    COUNT_AFTER=$(/usr/sbin/ipset list "$SET_NAME" 2>/dev/null | grep "Number of entries:" | awk '{print $4}')
    [[ -z "$COUNT_AFTER" ]] && COUNT_AFTER=0

    ADDED_NOW=$((COUNT_AFTER - COUNT_BEFORE))

    if [[ "$ADDED_NOW" -lt 0 ]]; then
        REMOVED_COUNT=$(( -ADDED_NOW ))
        ADDED_NOW=0
    else
        REMOVED_COUNT=0
    fi

    SKIPPED=$((TOTAL_IN_FILE - ADDED_NOW))
    [[ "$SKIPPED" -lt 0 ]] && SKIPPED=0

    if ! /usr/sbin/iptables -C INPUT -m set --match-set "$SET_NAME" src -j DROP 2>/dev/null; then
        /usr/sbin/iptables -I INPUT -m set --match-set "$SET_NAME" src -j DROP
    fi

    echo "$(date "+%Y-%m-%d %H:%M:%S") - Kernel-IPSet erfolgreich aktualisiert."
    echo "   -> Einzigartige Einträge in Listen: $TOTAL_IN_FILE"
    echo "   -> Neu eingetragen: $ADDED_NOW"
    echo "   -> Übersprungen (bereits vorhanden): $SKIPPED"
    echo "   -> Automatisch entfernt (abgelaufen/Feed entfernt): $REMOVED_COUNT"
    echo "   -> Total im Kernel: $COUNT_AFTER"

    STATS_JSON="/home/keyhelp/www/keyhelp/dashboard-layout/firewall-feeds/loadlist_last_run.json"
    if [[ -f "$STATS_JSON" ]]; then
        /usr/bin/python3 - "$STATS_JSON" "$ADDED_NOW" "$SKIPPED" "$COUNT_AFTER" << 'PYSTATS'
import json, sys

path, added, skipped, total = sys.argv[1], int(sys.argv[2] or 0), int(sys.argv[3] or 0), int(sys.argv[4] or 0)
with open(path, "r", encoding="utf-8") as f:
    d = json.load(f)
d["newly_added"] = added
d["skipped_existing"] = skipped
d["kernel_total"] = total
with open(path, "w", encoding="utf-8") as f:
    json.dump(d, f, indent=2, ensure_ascii=False)
    f.write("\n")
PYSTATS
    fi

    /usr/bin/chown -R keyhelp:keyhelp /home/keyhelp/www/keyhelp/dashboard-layout/firewall-feeds 2>/dev/null || true
else
    echo "$(date "+%Y-%m-%d %H:%M:%S") - FEHLER: IPSet '$SET_NAME' existiert nicht."
fi
/usr/bin/chown -R keyhelp:keyhelp /home/keyhelp/www/keyhelp/dashboard-layout/firewall-feeds 2>/dev/null || true

# 3. Aufräumen
/usr/bin/rm -f "$TMP_FEED" "$CLEAN_FILE" "$WHITELIST_DEL_FILE" "$FEED_DEL_FILE"
# KeyHelp Kernel Firewall & IPSet Ban (AbuseIPDB, FireHOL & Custom Feeds)

Fast kernel-level IP and CIDR blocking via IPSet for KeyHelp servers, including a live status dashboard widget and a feed management overlay to toggle, add, and trigger blocklists.

<img width="821" height="253" alt="Screenshot 2026-12-01 011529" src="https://github.com/user-attachments/assets/65e34dc3-52d0-4d5d-aac7-3e78b392014f" />

> [!NOTE]
> If you installed the script before version 1.0.4, you can delete the old `/home/keyhelp/www/keyhelp/dashboard-layout/dashboard_abuseip.js` file (`rm -f /home/keyhelp/www/keyhelp/dashboard-layout/dashboard_abuseip.js`).


---
> [!IMPORTANT]
> **Important Notes from the Scripts**
> * **Requirements:**
>   * **OS & Memory:** Ubuntu or Debian with `systemd` and kernel `ipset` (`hash:net`) support, at least **1 GB RAM** recommended.
>   * **Tools & Access:** Root privileges, outbound internet access, and `ipset`, `iptables`, `python3`, and `wget` installed.
>   * **KeyHelp:** Optional – only needed for KeyHelp dashboard integration, status files, and feed management.
> * **Dynamic Blocklists & Deduplication:** `loadlist.sh` reads active feeds from `/home/keyhelp/www/keyhelp/dashboard-layout/firewall-feeds/firewall_feeds.json` (with built-in defaults `abuseipdb-s100-3d.ipv4` and `firehol_level1.netset`), filters out loopback (`127.*`) and private (`172.16.0.0/12`) ranges, removes duplicates across feeds, and writes import statistics to `loadlist_last_run.json`.
> * **Kernel IPSet & 7-Day Timeout:** `loadlist.sh` creates and updates `f2b-iplistblock` (`hash:net`) with `maxelem 1000000` and `timeout 604800` (7 days) directly in the kernel without requiring Fail2Ban. If an `f2b-iplistblock` set without a timeout already exists, run `ipset destroy f2b-iplistblock` once beforehand.
> * **Firewall & DHCP:** `loadlist.sh` automatically ensures the `INPUT` `DROP` rule for `f2b-iplistblock` is present and allows DHCP traffic (UDP `67`/`68`) so lease renewals are never blocked.
> * **Persistent Stats & Ownership:** `live_status.sh` stores cumulative and daily counters in `/root/banip/`, copies `f2b_status.txt` to `/home/keyhelp/www/keyhelp/f2b_status.txt` with `0644` and `keyhelp:keyhelp` ownership, and symlinks `/home/keyhelp/www/keyhelp/public/f2b_status.txt` when `/home/keyhelp/www/keyhelp/public` exists. `loadlist.sh` also sets `keyhelp:keyhelp` ownership on `/home/keyhelp/www/keyhelp/dashboard-layout/firewall-feeds` and its JSON files.


## File Structure

```text
/root/banip/
├── loadlist.sh                        # Fetches blocklists, applies whitelist & updates kernel IPSet
├── live_status.sh                     # Tracks blocked IPs, packets & persistent byte counters
├── f2b_status.txt                     # Generated status line (mirrored to KeyHelp webroot)
├── .daily_bytes_start                 # Auto-generated daily traffic baseline cache
└── .persistent_total                  # Auto-generated cumulative counter offset across reboots

/home/keyhelp/www/keyhelp/
├── f2b_status.txt                     # Public status file read by the dashboard widget
└── dashboard-layout/
    └── firewall-feeds/
        ├── firewall_feeds.php         # Session, same-origin & CSRF-protected feed/whitelist API
        ├── dashboard_abuseip.js       # Dashboard widget, theme detection & management overlay
        ├── firewall_feeds.json        # Auto-generated feed & whitelist configuration
        ├── loadlist_last_run.json     # Auto-generated import & deduplication statistics
        ├── .trigger_loadlist          # Runtime trigger file watched by f2b-status.service
        ├── .firewall_feeds_ratelimit  # Auto-generated POST rate-limit timestamp
        └── .github_update_cache.json  # Auto-generated 15-minute GitHub release check cache

/etc/systemd/system/
├── f2b-status.service                 # Oneshot service updating stats & executing loadlist trigger
├── f2b-status.timer                   # Timer running f2b-status.service every 1 minute
└── loadlist-boot.service              # Oneshot boot service loading the IPSet on server startup
```


## 1. Create Directories, Download Files & Enable Dashboard Widget

1. Download the backend scripts, feed API (`firewall_feeds.php`), and dashboard widget (`dashboard_abuseip.js`), initialize `.trigger_loadlist`, and set permissions:

```bash
mkdir -p /root/banip /home/keyhelp/www/keyhelp/dashboard-layout/firewall-feeds

wget -O /root/banip/live_status.sh https://github.com/NicoMSH-plugins/keyhelp-kernel-ipset-firewall/releases/download/1.4.0/live_status.sh
wget -O /root/banip/loadlist.sh https://github.com/NicoMSH-plugins/keyhelp-kernel-ipset-firewall/releases/download/1.4.0/loadlist.sh
chmod +x /root/banip/live_status.sh /root/banip/loadlist.sh

wget -O /home/keyhelp/www/keyhelp/dashboard-layout/firewall-feeds/firewall_feeds.php https://github.com/NicoMSH-plugins/keyhelp-kernel-ipset-firewall/releases/download/1.4.0/firewall_feeds.php
wget -O /home/keyhelp/www/keyhelp/dashboard-layout/firewall-feeds/dashboard_abuseip.js https://github.com/NicoMSH-plugins/keyhelp-kernel-ipset-firewall/releases/download/1.4.0/dashboard_abuseip.js

chown -R keyhelp:keyhelp /home/keyhelp/www/keyhelp/dashboard-layout/firewall-feeds
```

2. Starting with KeyHelp 26.3, the panel uses `/home/keyhelp/www/keyhelp/public/` as its document root. If `/home/keyhelp/www/keyhelp/public` exists and `/dashboard-layout` is not already mapped in Apache, configure an alias so `dashboard-layout/firewall-feeds/firewall_feeds.php` remains reachable:

```bash
if [ -d "/home/keyhelp/www/keyhelp/public" ] && [ -d "/etc/apache2/conf-available" ]; then
    cat <<'EOF' > /etc/apache2/conf-available/keyhelp-dashboard-layout.conf
Alias /dashboard-layout /home/keyhelp/www/keyhelp/dashboard-layout

<Directory /home/keyhelp/www/keyhelp/dashboard-layout>
    Options -Indexes +FollowSymLinks
    AllowOverride All
    Require all granted
</Directory>
EOF
    a2enconf keyhelp-dashboard-layout
    apache2ctl configtest && systemctl reload apache2
fi
```

3. Log in to KeyHelp as an administrator, navigate to **Configuration → White Label**, click the **pencil icon** next to **All Languages**, and add `dashboard-layout/firewall-feeds/dashboard_abuseip.js` to **Additional JavaScript**:

```javascript
if ('admin_dashboard' === getUrlQueryParameterValue('page')) {
    $(function() {
        const ts = '?_=' + Date.now();
//      $.getScript('dashboard-layout/dashboard_layout.js' + ts); //load first if installed
        $.getScript('dashboard-layout/firewall-feeds/dashboard_abuseip.js' + ts);
    });
}
```

The dashboard card places the **Manage Lists** button in the top-right header, shows version and release update status in the bottom-left footer, and opens a theme-aware overlay (supporting both Light and Dark mode) with:
- **Blocklists & Whitelist tabs:** Toggle or add custom feed URLs, and manage protected IPv4 addresses or CIDR ranges with optional notes.
- A top-right **Last Loadlist Import** summary box showing valid entries, removed duplicates, whitelisted entries skipped, newly added/skipped existing entries, and total kernel entries.
- **Save** and **Run Loadlist** actions (creating `.trigger_loadlist` automatically on click for `f2b-status.service` to pick up on the next timer run).

---

## 2. Set Up Systemd Service & Timer for Live Status & Trigger

Create the service file (`/etc/systemd/system/f2b-status.service`):

```bash
nano /etc/systemd/system/f2b-status.service
```

Paste the following content and save the file (`Ctrl+O`, `Enter`, `Ctrl+X`):

```ini
[Unit]
Description=Updates the Fail2Ban IPSet status for monitoring
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/bin/bash /root/banip/live_status.sh
ExecStartPost=/usr/bin/bash -c 'TF="/home/keyhelp/www/keyhelp/dashboard-layout/firewall-feeds/.trigger_loadlist"; if [ -f "$TF" ] && grep -qx "run" "$TF"; then printf "idle\n" > "$TF" && /root/banip/loadlist.sh && /usr/bin/bash /root/banip/live_status.sh; fi'

[Install]
WantedBy=multi-user.target
```

Create or verify the timer file (`/etc/systemd/system/f2b-status.timer`):

```bash
nano /etc/systemd/system/f2b-status.timer
```

Paste the following content and save the file (`Ctrl+O`, `Enter`, `Ctrl+X`):

```ini
[Unit]
Description=Runs the f2b-status script every 1 minute

[Timer]
OnBootSec=30s
OnUnitActiveSec=1min
Unit=f2b-status.service

[Install]
WantedBy=timers.target
```

Reload systemd and enable the timer:

```bash
systemctl daemon-reload
systemctl enable --now f2b-status.timer
systemctl start f2b-status.service
```

---

## 3. Set Up Boot Service (`loadlist-boot.service`)

Since `/root/banip/loadlist.sh` creates and manages the kernel IPSet `f2b-iplistblock` (`hash:net`, `maxelem 1000000`, `timeout 604800` = 7 days) as well as the `iptables` rules directly, no Fail2Ban filter or jail is required. To ensure the blocklist is loaded automatically after a server reboot, create a `systemd` oneshot service.

Create the service file:

```bash
nano /etc/systemd/system/loadlist-boot.service
```

Paste the following content and save the file (`Ctrl+O`, `Enter`, `Ctrl+X`):

```ini
[Unit]
Description=Load IP Blocklist at Boot
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/bash /root/banip/loadlist.sh
RemainAfterExit=true

[Install]
WantedBy=multi-user.target
```

Reload `systemd`, enable the service at boot, and verify its status:

```bash
systemctl daemon-reload
systemctl enable loadlist-boot.service
systemctl start loadlist-boot.service
systemctl status loadlist-boot.service --no-pager
```
> [!TIP]
> Optional check to verify that the kernel IPSet is active with `maxelem 1000000` and `timeout 604800`:
>
> ```bash
> ipset list f2b-iplistblock | head -n 10
> ```

---

## 4. Set Up Daily Cron Job in KeyHelp

1. Log in to KeyHelp as an administrator, go to **Configuration → Scheduled Tasks**, and click **Add Task**.
2. Fill in the fields as follows and click **Save**:
  - **Enabled:** Yes
  - **Description:** `IP Blocklist`
  - **Task Type:** Execute command
  - **Command:** `/root/banip/loadlist.sh`
  - **Schedule:** Daily (choose your preferred time)
  - **Owner:** `-- System (root) --`

---

## 5. Run Initial Test & Start

Either trigger the newly created scheduled task in KeyHelp by clicking the **blue play icon** on the right, or run it directly in your terminal:

```bash
bash /root/banip/loadlist.sh
```

Everything will now run automatically. Once the blocklists have been fetched and imported, the blocked IPs, packet counts, traffic stats, and feed management overlay will be available on your KeyHelp dashboard. Enjoy!

## Changelog
<details>
<summary><b>Show / Expand Changelog History</b></summary>

#### v1.3.0 (2026-11-21)
- **Removed Fail2Ban Requirement**: Replaced the Fail2Ban filter and jail setup (`[iplistblock]`) with direct kernel IPSet management via `loadlist.sh` (`hash:net`, `maxelem 1000000`, `timeout 604800` for automatic 7-day expiration).
- **Added Boot Service (`loadlist-boot.service`)**: Added documentation and setup instructions for the `systemd` oneshot service to automatically load the IP blocklist into the kernel on server reboot.
- **Light & Dark Mode Support**: Added automatic theme detection based on background luminance so the dashboard widget renders with clear contrast in both Light and Dark mode.
- **Updated Traffic Labels**: Clarified traffic labels to explicitly reflect blocked traffic (`Blocked Traffic Total` / `Blocked Traffic Today`).

#### v1.4.0 (2026-12-01)
- **Feed Management Overlay (`firewall_feeds.php` & `dashboard_abuseip.js`)**: Added a modal overlay to view, enable/disable, add custom feed URLs, and trigger `loadlist.sh` via `.trigger_loadlist` and `f2b-status.service` (`ExecStartPost`).
- **Whitelist Management & Kernel Cleanup**: Added a Whitelist tab in the overlay to protect IPv4 addresses and CIDR ranges with optional notes, skip them during import in `loadlist.sh`, and remove matching entries from the active kernel IPSet.
- **Import Statistics Box**: Added `loadlist_last_run.json` output in `loadlist.sh` and a top-right import stats panel in the overlay showing valid entries, removed duplicates, whitelisted entries skipped, newly added/skipped entries, and total kernel entries.
- **Header Button, Release Update Footer, Light Mode & Ownership**: Moved the management button into the card header, added a bottom-left version/release update status bar, improved Light/Dark theme detection for the overlay, and ensured `keyhelp:keyhelp` ownership on generated status and feed files.
</details>

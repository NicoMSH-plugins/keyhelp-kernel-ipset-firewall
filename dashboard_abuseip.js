if ('admin_dashboard' === getUrlQueryParameterValue('page')) {
    $(function() {
        if ($('#abuseipdb-status-card').length) return;

        function isLightThemeActive() {
            const htmlAttr = (document.documentElement.getAttribute('data-theme') || '').toLowerCase();
            const bodyAttr = (document.body.getAttribute('data-theme') || '').toLowerCase();
            if (htmlAttr === 'light' || bodyAttr === 'light') return true;
            if (htmlAttr === 'dark' || bodyAttr === 'dark') return false;

            const targets = [
                document.querySelector('#abuseipdb-status-card'),
                document.querySelector('.card, .box'),
                document.querySelector('#content, main, .page-content'),
                document.body,
                document.documentElement
            ];
            for (const el of targets) {
                if (!el) continue;
                const bg = window.getComputedStyle(el).backgroundColor;
                const match = bg && bg.match(/rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([0-9.]+))?/i);
                if (match) {
                    const alpha = match[4] !== undefined ? Number(match[4]) : 1;
                    if (alpha === 0) continue;
                    const r = Number(match[1]), g = Number(match[2]), b = Number(match[3]);
                    const luminance = (0.299 * r + 0.587 * g + 0.114 * b) / 255;
                    if (luminance > 0.62) return true;
                    if (luminance <= 0.62) return false;
                }
            }
            return false;
        }

        function escapeHtml(val) {
            return $('<div>').text(String(val ?? '')).html();
        }

        function isValidIpv4OrCidr(val) {
            const m = String(val || '').trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/);
            if (!m) return false;
            for (let i = 1; i <= 4; i++) {
                const octet = Number(m[i]);
                if (octet < 0 || octet > 255) return false;
            }
            if (m[5] !== undefined) {
                const cidr = Number(m[5]);
                if (cidr < 0 || cidr > 32) return false;
            }
            return true;
        }

        function findDashboardAnchor() {
            let $portTable = $('table').filter(function() {
                let htmlText = $(this).text();
                return htmlText.includes('FTP') && htmlText.includes('SSH');
            }).first();

            if (!$portTable.length) {
                $portTable = $('table').filter(function() {
                    return $(this).find('.fa-network-wired, .fa-server, .fa-desktop').length > 0;
                }).first();
            }

            let $portCard = $portTable.closest('.card, .box');
            if ($portCard.length) {
                return { $el: $portCard, mode: 'before' };
            }

            const containerSelectors = [
                '#content .container-fluid',
                '#content .container',
                '.page-content .container-fluid',
                '.page-content .container',
                'main .container-fluid',
                'main .container',
                '#content',
                'main'
            ];

            for (const sel of containerSelectors) {
                const $container = $(sel).first();
                if ($container.length) {
                    return { $el: $container, mode: 'prepend' };
                }
            }

            const $anyCard = $('.card, .box').first();
            if ($anyCard.length) {
                return { $el: $anyCard, mode: 'before' };
            }

            return null;
        }

        const anchor = findDashboardAnchor();
        if (!anchor) return;

        let htmlLang = $('html').attr('lang') || '';
        let isGerman = htmlLang.toLowerCase().startsWith('de');
        let txtLoading = isGerman ? 'Lade Live-Daten...' : 'Loading live data...';
        let feedsCsrfToken = '';
        let cachedFeeds = [];
        let cachedWhitelist = [];
        let cachedLastRun = null;
        let cachedUpdateInfo = {
            current_version: '1.4.0',
            latest_version: '1.4.0',
            has_update: false,
            release_url: 'https://github.com/NicoMSH-plugins/keyhelp-kernel-ipset-firewall/releases'
        };
        let loadlistUnlocked = false;

        const FEEDS_ENDPOINT = 'dashboard-layout/firewall-feeds/firewall_feeds.php';

        let txt = isGerman ? {
            ips: "Gesperrte IPs",
            total: "Geblockter Datenverkehr Gesamt",
            daily: "Geblockter Datenverkehr Heute",
            packets: "Abgefangene / Blockierte Pakete",
            update: "Letztes Update",
            manageLists: "Listen verwalten"
        } : {
            ips: "Blocked IPs",
            total: "Blocked Total Traffic",
            daily: "Blocked Traffic Today",
            packets: "Intercepted / Blocked Packets",
            update: "Last Update",
            manageLists: "Manage Lists"
        };

        const initLight = isLightThemeActive();
        const initBtnColor = initLight ? '#1d4ed8' : '#93c5fd';
        const initBtnBg = initLight ? 'rgba(37, 99, 235, 0.09)' : 'rgba(59, 130, 246, 0.14)';
        const initBtnBorder = initLight ? 'rgba(37, 99, 235, 0.32)' : 'rgba(59, 130, 246, 0.38)';

        let $abuseBox = $(`
            <div class="card mt-5 mb-5" id="abuseipdb-status-card" style="margin-top: 1.5rem !important; margin-bottom: 1.5rem !important;">
                <header class="card-header" style="align-items: center;">
                    <span class="card-header-icon">
                        <i class="fas fa-shield-alt" style="color: #3273dc;"></i>
                    </span>
                    <p class="card-header-title">AbuseIPDB & Kernel-Firewall (IPSet)</p>
                    <div style="display: inline-flex; align-items: center; margin-left: auto; padding-right: 1rem;">
                        <button type="button" id="kh-fw-open-feeds-btn"
                            style="display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 6px; font-size: 11.5px; font-weight: 600; border: 1px solid ${initBtnBorder}; background: ${initBtnBg}; color: ${initBtnColor}; cursor: pointer;">
                            <i class="fas fa-list"></i>
                            <span>${txt.manageLists}</span>
                            <span id="kh-fw-feeds-count-badge" style="padding: 0 6px; border-radius: 999px; background: rgba(59, 130, 246, 0.2);">2/2</span>
                        </button>
                    </div>
                </header>
                <div class="card-content">
                    <div id="abuseipdb-status-content" class="columns is-multiline is-mobile">
                        <div class="column is-12 has-text-grey">${txtLoading}</div>
                    </div>
                </div>
            </div>
        `);

        if (anchor.mode === 'before') {
            anchor.$el.before($abuseBox);
        } else {
            anchor.$el.prepend($abuseBox);
        }

        function syncHeaderButtonTheme() {
            const light = isLightThemeActive();
            const $btn = $('#kh-fw-open-feeds-btn');
            if (!$btn.length) return;
            $btn.css({
                color: light ? '#1d4ed8' : '#93c5fd',
                background: light ? 'rgba(37, 99, 235, 0.09)' : 'rgba(59, 130, 246, 0.14)',
                borderColor: light ? 'rgba(37, 99, 235, 0.32)' : 'rgba(59, 130, 246, 0.38)'
            });
        }

        function formatNumber(n) {
            if (typeof n !== 'number' || Number.isNaN(n)) return '-';
            return n.toLocaleString(isGerman ? 'de-DE' : 'en-US');
        }

        function renderFooterHtml(updTime) {
            const light = isLightThemeActive();
            const info = cachedUpdateInfo || {};
            const currentVer = escapeHtml(info.current_version || '1.4.0');
            const latestVer = escapeHtml(info.latest_version || currentVer);
            const hasUpdate = Boolean(info.has_update);
            const relUrl = escapeHtml(info.release_url || 'https://github.com/NicoMSH-plugins/keyhelp-kernel-ipset-firewall/releases');

            const updText = light ? '#15803d' : '#86efac';
            const updBg = light ? 'rgba(21, 128, 61, 0.1)' : 'rgba(34, 197, 94, 0.14)';
            const updBorder = light ? 'rgba(21, 128, 61, 0.32)' : 'rgba(34, 197, 94, 0.38)';
            const mutedColor = light ? '#475569' : '#94a3b8';

            const verLabel = isGerman
                ? `Installierte Version: <strong>${currentVer}</strong>`
                : `Installed version: <strong>${currentVer}</strong>`;

            let statusPart = '';
            if (hasUpdate) {
                const availLabel = isGerman
                    ? `Neue Version verfügbar (${latestVer})`
                    : `New version available (${latestVer})`;
                const openLabel = isGerman ? 'Release öffnen' : 'Open release';
                statusPart = `
                    <span style="color: ${updText}; font-weight: 600;">${availLabel}</span>
                    <a href="${relUrl}" target="_blank" rel="noopener noreferrer"
                        style="display: inline-flex; align-items: center; gap: 0.35rem; padding: 0.2rem 0.55rem; border-radius: 5px; font-size: 0.72rem; font-weight: 600; color: ${updText}; background: ${updBg}; border: 1px solid ${updBorder}; text-decoration: none;">
                        <i class="fas fa-external-link-alt"></i>
                        <span>${openLabel}</span>
                    </a>
                `;
            } else {
                statusPart = `<span style="opacity: 0.85;">• ${isGerman ? 'Aktuelle Version' : 'Up to date'}</span>`;
            }

            return `
                <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 0.5rem; width: 100%; font-size: 0.75rem; color: ${mutedColor};">
                    <div style="display: inline-flex; align-items: center; gap: 0.45rem; flex-wrap: wrap;">
                        <i class="fas fa-download"></i>
                        <span>${verLabel}</span>
                        ${statusPart}
                    </div>
                    <div style="display: inline-flex; align-items: center; gap: 0.45rem;">
                        <span><i class="far fa-clock mr-1"></i> ${txt.update}: ${escapeHtml(updTime)}</span>
                    </div>
                </div>
            `;
        }

        function fetchFeedsMeta(callback) {
            $.getJSON(FEEDS_ENDPOINT + '?_=' + Date.now()).done(function(res) {
                if (res && res.csrf_token) {
                    feedsCsrfToken = String(res.csrf_token);
                }
                if (res && Array.isArray(res.feeds)) {
                    cachedFeeds = res.feeds;
                    const activeCount = cachedFeeds.filter(f => f && f.enabled !== false).length;
                    $('#kh-fw-feeds-count-badge').text(`${activeCount}/${cachedFeeds.length}`);
                }
                if (res && Array.isArray(res.whitelist)) {
                    cachedWhitelist = res.whitelist;
                }
                if (res && res.last_run) {
                    cachedLastRun = res.last_run;
                }
                if (res && res.update_info && typeof res.update_info === 'object') {
                    cachedUpdateInfo = res.update_info;
                    const $footerWrap = $('#kh-fw-status-footer-wrap');
                    if ($footerWrap.length) {
                        const curUpd = $footerWrap.attr('data-upd') || '-';
                        $footerWrap.html(renderFooterHtml(curUpd));
                    }
                }
                if (typeof callback === 'function') callback(res);
            });
        }

        function openFeedsOverlay() {
            if ($('#kh-fw-feeds-overlay').length) return;

            const light = isLightThemeActive();
            const bgBackdrop = light ? 'rgba(15, 23, 42, 0.32)' : 'rgba(2, 6, 23, 0.62)';
            const bgOverlay = light ? '#ffffff' : 'rgba(15, 20, 32, 0.98)';
            const textPrimary = light ? '#0f172a' : '#f3f4f6';
            const textMuted = light ? '#475569' : '#9ca3af';
            const cardBg = light ? '#f8fafc' : '#1f2937';
            const statsBg = light ? '#f1f5f9' : 'rgba(30, 41, 59, 0.85)';
            const inputBg = light ? '#ffffff' : '#111827';
            const borderCol = light ? '#cbd5e1' : 'rgba(156, 163, 175, 0.28)';

            const titleText = isGerman ? 'IPSet-Blocklisten & Whitelist verwalten' : 'Manage IPSet Blocklists & Whitelist';
            const subText = isGerman
                ? 'Blocklisten aktivieren/hinzufügen sowie eigene IPs oder CIDR-Netze dauerhaft vor Sperren schützen.'
                : 'Toggle or add blocklists and protect trusted IPs or CIDR ranges from being blocked.';

            const $backdrop = $(`
                <div id="kh-fw-feeds-backdrop"
                    style="position: fixed; inset: 0; z-index: 99998; background: ${bgBackdrop}; backdrop-filter: blur(2px);"></div>
            `);

            const $overlay = $(`
                <div id="kh-fw-feeds-overlay"
                    style="position: fixed; inset: 24px; max-width: 960px; margin: auto; z-index: 99999; background: ${bgOverlay}; border: 1px solid ${borderCol}; border-radius: 12px; box-shadow: 0 24px 60px rgba(0,0,0,${light ? '0.22' : '0.65'}); display: flex; flex-direction: column; padding: 20px 24px; color: ${textPrimary}; box-sizing: border-box;">
                    <div style="display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; padding-bottom: 12px; border-bottom: 1px solid ${borderCol}; flex-wrap: wrap;">
                        <div style="min-width: 240px; flex: 1;">
                            <div style="font-size: 15px; font-weight: 700;">${titleText}</div>
                            <div style="font-size: 12px; color: ${textMuted}; margin-top: 2px;">${subText}</div>
                            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-top: 10px;">
                                <button type="button" id="kh-fw-feeds-run" disabled
                                    style="padding: 6px 12px; font-size: 13px; font-weight: 600; border-radius: 6px; border: 1px solid rgba(16,185,129,0.45); background: rgba(16,185,129,0.14); color: ${light ? '#047857' : '#6ee7b7'}; opacity: 0.45; cursor: not-allowed;">
                                    ${isGerman ? 'Loadlist ausführen' : 'Run Loadlist'}
                                </button>
                                <button type="button" id="kh-fw-feeds-close"
                                    style="padding: 6px 12px; font-size: 13px; border-radius: 6px; border: 1px solid ${borderCol}; background: ${light ? '#ffffff' : 'transparent'}; color: ${textPrimary}; cursor: pointer;">
                                    ${isGerman ? 'Schließen' : 'Close'}
                                </button>
                                <button type="button" id="kh-fw-feeds-save"
                                    style="padding: 6px 14px; font-size: 13px; font-weight: 600; border-radius: 6px; border: none; background: #3b82f6; color: #ffffff; cursor: pointer;">
                                    ${isGerman ? 'Speichern' : 'Save'}
                                </button>
                                <span id="kh-fw-feeds-status" style="font-size: 12px; font-weight: 600;"></span>
                            </div>
                        </div>

                        <div id="kh-fw-lastrun-box"
                            style="min-width: 280px; max-width: 390px; padding: 10px 12px; border-radius: 8px; background: ${statsBg}; border: 1px solid ${borderCol}; font-size: 11.5px; line-height: 1.55;">
                            <div style="font-weight: 700; margin-bottom: 3px; color: ${textPrimary};">
                                <i class="fas fa-terminal" style="margin-right: 5px; color: #3b82f6;"></i>
                                ${isGerman ? 'Letzter Loadlist-Import' : 'Last Loadlist Import'}
                            </div>
                            <div id="kh-fw-lastrun-body" style="color: ${textMuted};">
                                ${isGerman ? 'Noch keine Import-Statistik vorhanden.' : 'No import statistics yet.'}
                            </div>
                        </div>
                    </div>

                    <div style="margin-top: 12px; display: flex; align-items: center; gap: 8px; border-bottom: 1px solid ${borderCol}; padding-bottom: 10px;">
                        <button type="button" class="kh-fw-tab-btn" data-tab="feeds"
                            style="padding: 6px 13px; font-size: 12.5px; font-weight: 700; border-radius: 6px; border: 1px solid rgba(59,130,246,0.45); background: rgba(59,130,246,0.16); color: ${light ? '#1d4ed8' : '#93c5fd'}; cursor: pointer;">
                            <i class="fas fa-ban" style="margin-right: 5px;"></i>
                            <span>${isGerman ? 'Blocklisten' : 'Blocklists'} (<span id="kh-tab-feeds-count">0</span>)</span>
                        </button>
                        <button type="button" class="kh-fw-tab-btn" data-tab="whitelist"
                            style="padding: 6px 13px; font-size: 12.5px; font-weight: 700; border-radius: 6px; border: 1px solid ${borderCol}; background: transparent; color: ${textMuted}; cursor: pointer;">
                            <i class="fas fa-shield-alt" style="margin-right: 5px;"></i>
                            <span>Whitelist (<span id="kh-tab-wl-count">0</span>)</span>
                        </button>
                    </div>

                    <div id="kh-fw-panel-feeds" style="display: flex; flex-direction: column; flex: 1; min-height: 0;">
                        <div style="margin-top: 12px; display: flex; gap: 8px; flex-wrap: wrap;">
                            <input type="text" id="kh-feed-name" placeholder="${isGerman ? 'Name (z. B. FireHOL Level 2)' : 'Name (e.g., FireHOL Level 2)'}"
                                style="flex: 0 0 210px; padding: 7px 10px; border-radius: 6px; background: ${inputBg}; color: ${textPrimary}; border: 1px solid ${borderCol}; font-size: 13px;">
                            <input type="url" id="kh-feed-url" placeholder="https://..."
                                style="flex: 1; min-width: 240px; padding: 7px 10px; border-radius: 6px; background: ${inputBg}; color: ${textPrimary}; border: 1px solid ${borderCol}; font-size: 13px;">
                            <button type="button" id="kh-feed-add"
                                style="padding: 7px 14px; border-radius: 6px; border: 1px solid rgba(59,130,246,0.45); background: rgba(59,130,246,0.14); color: ${light ? '#1d4ed8' : '#93c5fd'}; font-size: 13px; font-weight: 600; cursor: pointer;">
                                + ${isGerman ? 'Link hinzufügen' : 'Add Link'}
                            </button>
                        </div>

                        <div id="kh-fw-feeds-summary" style="margin-top: 10px; font-size: 12px; color: ${textMuted};"></div>
                        <div id="kh-fw-feeds-list" style="margin-top: 10px; overflow-y: auto; flex: 1; display: flex; flex-direction: column; gap: 8px;"></div>
                    </div>

                    <div id="kh-fw-panel-whitelist" style="display: none; flex-direction: column; flex: 1; min-height: 0;">
                        <div style="margin-top: 12px; display: flex; gap: 8px; flex-wrap: wrap;">
                            <input type="text" id="kh-wl-target" placeholder="${isGerman ? 'IPv4 oder CIDR (z. B. 203.0.113.10 oder 198.51.100.0/24)' : 'IPv4 or CIDR (e.g., 203.0.113.10 or 198.51.100.0/24)'}"
                                style="flex: 0 0 280px; padding: 7px 10px; border-radius: 6px; background: ${inputBg}; color: ${textPrimary}; border: 1px solid ${borderCol}; font-size: 13px;">
                            <input type="text" id="kh-wl-note" placeholder="${isGerman ? 'Notiz / Beschreibung (optional, z. B. Monitoring / Heim-IP)' : 'Note / description (optional, e.g., Monitoring / Home IP)'}"
                                style="flex: 1; min-width: 210px; padding: 7px 10px; border-radius: 6px; background: ${inputBg}; color: ${textPrimary}; border: 1px solid ${borderCol}; font-size: 13px;">
                            <button type="button" id="kh-wl-add"
                                style="padding: 7px 14px; border-radius: 6px; border: 1px solid rgba(16,185,129,0.45); background: rgba(16,185,129,0.14); color: ${light ? '#047857' : '#6ee7b7'}; font-size: 13px; font-weight: 600; cursor: pointer;">
                                + ${isGerman ? 'IP / Netz schützen' : 'Add to Whitelist'}
                            </button>
                        </div>

                        <div id="kh-fw-wl-summary" style="margin-top: 10px; font-size: 12px; color: ${textMuted};"></div>
                        <div id="kh-fw-wl-list" style="margin-top: 10px; overflow-y: auto; flex: 1; display: flex; flex-direction: column; gap: 8px;"></div>
                    </div>
                </div>
            `);

            $('body').append($backdrop).append($overlay);
            let workingFeeds = cachedFeeds.map(item => Object.assign({}, item));
            let workingWhitelist = cachedWhitelist.map(item => Object.assign({}, item));
            let activeTab = 'feeds';
            let hasUnsavedChange = false;
            let pollTimer = null;

            function switchTab(tabName) {
                activeTab = tabName === 'whitelist' ? 'whitelist' : 'feeds';
                $('#kh-fw-panel-feeds').css('display', activeTab === 'feeds' ? 'flex' : 'none');
                $('#kh-fw-panel-whitelist').css('display', activeTab === 'whitelist' ? 'flex' : 'none');

                $('.kh-fw-tab-btn').each(function() {
                    const isThis = $(this).attr('data-tab') === activeTab;
                    if (isThis) {
                        const activeColor = activeTab === 'whitelist'
                            ? (light ? '#047857' : '#6ee7b7')
                            : (light ? '#1d4ed8' : '#93c5fd');
                        const activeBg = activeTab === 'whitelist'
                            ? 'rgba(16,185,129,0.16)'
                            : 'rgba(59,130,246,0.16)';
                        const activeBorder = activeTab === 'whitelist'
                            ? 'rgba(16,185,129,0.45)'
                            : 'rgba(59,130,246,0.45)';
                        $(this).css({ color: activeColor, background: activeBg, borderColor: activeBorder });
                    } else {
                        $(this).css({ color: textMuted, background: 'transparent', borderColor: borderCol });
                    }
                });
            }

            function renderLastRunBox(stats) {
                const $body = $('#kh-fw-lastrun-body');
                if (!$body.length) return;

                if (!stats || typeof stats !== 'object') {
                    const fallbackValid = workingFeeds.reduce((acc, f) => acc + ((f.enabled !== false && typeof f.entries === 'number') ? f.entries : 0), 0);
                    $body.html(isGerman
                        ? `Aktive Listeneinträge: <strong>${formatNumber(fallbackValid)}</strong><br><span style="font-size:11px;">Detaillierte Duplikat-Stats nach dem nächsten Loadlist-Lauf.</span>`
                        : `Active list entries: <strong>${formatNumber(fallbackValid)}</strong><br><span style="font-size:11px;">Duplicate stats appear after the next loadlist run.</span>`
                    );
                    return;
                }

                const cGreen = light ? '#15803d' : '#86efac';
                const cAmber = light ? '#b45309' : '#fcd34d';
                const cBlue = light ? '#1d4ed8' : '#93c5fd';
                const wlSkipped = typeof stats.whitelisted_skipped === 'number' ? stats.whitelisted_skipped : 0;

                if (isGerman) {
                    $body.html(`
                        <div>Gültige Einträge: <strong style="color:${textPrimary};">${formatNumber(stats.valid_total)}</strong> | Duplikate: <strong style="color:${cAmber};">${formatNumber(stats.duplicates_removed)}</strong>${wlSkipped > 0 ? ` | Whitelist: <strong style="color:${cGreen};">${formatNumber(wlSkipped)}</strong>` : ''}</div>
                        <div>Neu eingetragen: <strong style="color:${cGreen};">${formatNumber(stats.newly_added)}</strong> | Übersprungen (vorhanden): <strong>${formatNumber(stats.skipped_existing)}</strong></div>
                        <div style="font-size:11px; margin-top:2px;">Total im Kernel: <strong style="color:${cBlue};">${formatNumber(stats.kernel_total)}</strong> • ${escapeHtml(stats.updated || '')}</div>
                    `);
                } else {
                    $body.html(`
                        <div>Valid entries: <strong style="color:${textPrimary};">${formatNumber(stats.valid_total)}</strong> | Duplicates: <strong style="color:${cAmber};">${formatNumber(stats.duplicates_removed)}</strong>${wlSkipped > 0 ? ` | Whitelisted: <strong style="color:${cGreen};">${formatNumber(wlSkipped)}</strong>` : ''}</div>
                        <div>Newly added: <strong style="color:${cGreen};">${formatNumber(stats.newly_added)}</strong> | Skipped (existing): <strong>${formatNumber(stats.skipped_existing)}</strong></div>
                        <div style="font-size:11px; margin-top:2px;">Total in kernel: <strong style="color:${cBlue};">${formatNumber(stats.kernel_total)}</strong> • ${escapeHtml(stats.updated || '')}</div>
                    `);
                }
            }

            function syncRunButtonState() {
                const $btn = $('#kh-fw-feeds-run');
                if (!$btn.length) return;

                const canRun = Boolean(loadlistUnlocked);
                $btn.prop('disabled', !canRun);
                $btn.css({
                    opacity: canRun ? '1' : '0.45',
                    cursor: canRun ? 'pointer' : 'not-allowed'
                });
                $btn.attr('title', canRun
                    ? (isGerman ? 'Einmalig nach Änderung & Speichern ausführen' : 'Run once after saving changes')
                    : (isGerman ? 'Gesperrt – erst nach Änderung & Speichern verfügbar' : 'Locked – available after saving changes')
                );
            }

            function renderFeedsList() {
                const $list = $('#kh-fw-feeds-list').empty();
                let totalEntries = 0;
                let activeCount = 0;

                workingFeeds.forEach(function(item) {
                    if (item.enabled !== false) {
                        activeCount++;
                        if (typeof item.entries === 'number') {
                            totalEntries += item.entries;
                        }
                    }
                });

                $('#kh-tab-feeds-count').text(workingFeeds.length);

                const summaryText = isGerman
                    ? `Aktive Listen: <strong>${activeCount}</strong> von <strong>${workingFeeds.length}</strong> • Einträge gesamt (aktiv): <strong>${formatNumber(totalEntries)}</strong>`
                    : `Active lists: <strong>${activeCount}</strong> of <strong>${workingFeeds.length}</strong> • Total entries (active): <strong>${formatNumber(totalEntries)}</strong>`;
                $('#kh-fw-feeds-summary').html(summaryText);

                if (!workingFeeds.length) {
                    $list.append(`<div style="font-size: 12px; color: ${textMuted};">${isGerman ? 'Keine Listen vorhanden.' : 'No lists configured.'}</div>`);
                    syncRunButtonState();
                    return;
                }

                workingFeeds.forEach(function(item, idx) {
                    const enabled = item.enabled !== false;
                    const hasEntries = (typeof item.entries === 'number');
                    const entriesBadge = hasEntries
                        ? (isGerman ? `${formatNumber(item.entries)} Einträge` : `${formatNumber(item.entries)} entries`)
                        : (isGerman ? 'Wird beim Import gezählt...' : 'Counted on import...');
                    const updInfo = item.updated
                        ? (isGerman ? `Stand: ${escapeHtml(item.updated)}` : `Updated: ${escapeHtml(item.updated)}`)
                        : '';
                    const builtinTag = item.builtin
                        ? `<span style="padding: 1px 6px; border-radius: 999px; font-size: 11px; background: rgba(59,130,246,0.16); color: ${light ? '#1d4ed8' : '#93c5fd'};">Standard</span>`
                        : `<span style="padding: 1px 6px; border-radius: 999px; font-size: 11px; background: rgba(16,185,129,0.16); color: ${light ? '#047857' : '#6ee7b7'};">Custom</span>`;

                    const removeBtn = item.builtin
                        ? `<span style="font-size: 11px; color: ${textMuted};">${isGerman ? 'Geschützt' : 'Protected'}</span>`
                        : `<button type="button" class="kh-feed-remove" data-idx="${idx}"
                                style="padding: 4px 9px; font-size: 12px; border-radius: 5px; border: 1px solid rgba(239,68,68,0.4); background: rgba(239,68,68,0.12); color: ${light ? '#b91c1c' : '#fca5a5'}; cursor: pointer;">
                                ${isGerman ? 'Entfernen' : 'Remove'}
                           </button>`;

                    $list.append(`
                        <div style="display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 10px 12px; border-radius: 8px; background: ${cardBg}; border: 1px solid ${borderCol}; opacity: ${enabled ? '1' : '0.62'};">
                            <div style="min-width: 0; flex: 1;">
                                <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                                    <label style="display: inline-flex; align-items: center; gap: 6px; cursor: pointer; font-size: 13px; font-weight: 700;">
                                        <input type="checkbox" class="kh-feed-toggle" data-idx="${idx}" ${enabled ? 'checked' : ''}>
                                        <span>${escapeHtml(item.name || ('Feed #' + (idx + 1)))}</span>
                                    </label>
                                    ${builtinTag}
                                    <span style="padding: 1px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; background: rgba(59,130,246,0.14); color: ${light ? '#1d4ed8' : '#93c5fd'};">
                                        ${escapeHtml(entriesBadge)}
                                    </span>
                                    ${updInfo ? `<span style="font-size: 11px; color: ${textMuted};">${updInfo}</span>` : ''}
                                </div>
                                <div style="font-size: 12px; color: ${light ? '#1d4ed8' : '#93c5fd'}; word-break: break-all; margin-top: 4px;">
                                    ${escapeHtml(item.url || '')}
                                </div>
                            </div>
                            <div style="flex-shrink: 0;">
                                ${removeBtn}
                            </div>
                        </div>
                    `);
                });

                syncRunButtonState();
            }

            function renderWhitelist() {
                const $list = $('#kh-fw-wl-list').empty();
                const activeWlCount = workingWhitelist.filter(w => w.enabled !== false).length;

                $('#kh-tab-wl-count').text(workingWhitelist.length);

                const summaryText = isGerman
                    ? `Aktive Whitelist-Einträge: <strong>${activeWlCount}</strong> von <strong>${workingWhitelist.length}</strong> • Werden beim Import übersprungen und aus dem Kernel-IPSet entfernt.`
                    : `Active whitelist entries: <strong>${activeWlCount}</strong> of <strong>${workingWhitelist.length}</strong> • Skipped during import and removed from the kernel IPSet.`;
                $('#kh-fw-wl-summary').html(summaryText);

                if (!workingWhitelist.length) {
                    $list.append(`<div style="font-size: 12px; color: ${textMuted};">${isGerman ? 'Noch keine Whitelist-Einträge vorhanden.' : 'No whitelist entries yet.'}</div>`);
                    return;
                }

                workingWhitelist.forEach(function(item, idx) {
                    const enabled = item.enabled !== false;
                    const isCidr = String(item.target || '').includes('/');
                    const typeTag = isCidr
                        ? `<span style="padding: 1px 6px; border-radius: 999px; font-size: 11px; background: rgba(16,185,129,0.16); color: ${light ? '#047857' : '#6ee7b7'};">CIDR-Netz</span>`
                        : `<span style="padding: 1px 6px; border-radius: 999px; font-size: 11px; background: rgba(59,130,246,0.16); color: ${light ? '#1d4ed8' : '#93c5fd'};">IPv4</span>`;

                    const addedInfo = item.added
                        ? (isGerman ? `Hinzugefügt: ${escapeHtml(item.added)}` : `Added: ${escapeHtml(item.added)}`)
                        : '';

                    $list.append(`
                        <div style="display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 10px 12px; border-radius: 8px; background: ${cardBg}; border: 1px solid ${borderCol}; opacity: ${enabled ? '1' : '0.62'};">
                            <div style="min-width: 0; flex: 1;">
                                <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                                    <label style="display: inline-flex; align-items: center; gap: 6px; cursor: pointer; font-size: 13px; font-weight: 700; font-family: monospace;">
                                        <input type="checkbox" class="kh-wl-toggle" data-idx="${idx}" ${enabled ? 'checked' : ''}>
                                        <span>${escapeHtml(item.target || '')}</span>
                                    </label>
                                    ${typeTag}
                                    ${addedInfo ? `<span style="font-size: 11px; color: ${textMuted};">${addedInfo}</span>` : ''}
                                </div>
                                ${item.note ? `<div style="font-size: 12px; color: ${textMuted}; margin-top: 3px;">${escapeHtml(item.note)}</div>` : ''}
                            </div>
                            <div style="flex-shrink: 0;">
                                <button type="button" class="kh-wl-remove" data-idx="${idx}"
                                    style="padding: 4px 9px; font-size: 12px; border-radius: 5px; border: 1px solid rgba(239,68,68,0.4); background: rgba(239,68,68,0.12); color: ${light ? '#b91c1c' : '#fca5a5'}; cursor: pointer;">
                                    ${isGerman ? 'Entfernen' : 'Remove'}
                                </button>
                            </div>
                        </div>
                    `);
                });
            }

            renderLastRunBox(cachedLastRun);
            renderFeedsList();
            renderWhitelist();
            switchTab('feeds');

            fetchFeedsMeta(function(res) {
                if (res && Array.isArray(res.feeds)) {
                    workingFeeds = res.feeds.map(item => Object.assign({}, item));
                }
                if (res && Array.isArray(res.whitelist)) {
                    workingWhitelist = res.whitelist.map(item => Object.assign({}, item));
                }
                renderLastRunBox(cachedLastRun);
                renderFeedsList();
                renderWhitelist();
            });

            $overlay.on('click', '.kh-fw-tab-btn', function() {
                switchTab($(this).attr('data-tab'));
            });

            $overlay.on('change', '.kh-feed-toggle', function() {
                const idx = Number($(this).attr('data-idx'));
                if (!Number.isNaN(idx) && workingFeeds[idx]) {
                    workingFeeds[idx].enabled = $(this).is(':checked');
                    hasUnsavedChange = true;
                    renderFeedsList();
                }
            });

            $overlay.on('click', '.kh-feed-remove', function() {
                const idx = Number($(this).attr('data-idx'));
                if (!Number.isNaN(idx) && workingFeeds[idx] && !workingFeeds[idx].builtin) {
                    workingFeeds.splice(idx, 1);
                    hasUnsavedChange = true;
                    renderFeedsList();
                }
            });

            $overlay.on('change', '.kh-wl-toggle', function() {
                const idx = Number($(this).attr('data-idx'));
                if (!Number.isNaN(idx) && workingWhitelist[idx]) {
                    workingWhitelist[idx].enabled = $(this).is(':checked');
                    hasUnsavedChange = true;
                    renderWhitelist();
                }
            });

            $overlay.on('click', '.kh-wl-remove', function() {
                const idx = Number($(this).attr('data-idx'));
                if (!Number.isNaN(idx) && workingWhitelist[idx]) {
                    workingWhitelist.splice(idx, 1);
                    hasUnsavedChange = true;
                    renderWhitelist();
                }
            });

            $('#kh-feed-add').on('click', function() {
                const rawUrl = String($('#kh-feed-url').val() || '').trim();
                let rawName = String($('#kh-feed-name').val() || '').trim();
                if (!/^https?:\/\/.+/i.test(rawUrl)) {
                    $('#kh-fw-feeds-status').css('color', '#f87171').text(isGerman ? 'Bitte gültige http(s)-URL eingeben.' : 'Please enter a valid http(s) URL.');
                    return;
                }
                if (workingFeeds.some(f => f.url === rawUrl)) {
                    $('#kh-fw-feeds-status').css('color', '#fbbf24').text(isGerman ? 'Dieser Link ist bereits eingetragen.' : 'This URL is already added.');
                    return;
                }
                if (!rawName) {
                    try {
                        rawName = new URL(rawUrl).hostname;
                    } catch (e) {
                        rawName = 'Custom Feed';
                    }
                }
                workingFeeds.push({
                    name: rawName,
                    url: rawUrl,
                    type: 'net',
                    builtin: false,
                    enabled: true,
                    entries: null,
                    probe: true
                });
                hasUnsavedChange = true;
                $('#kh-feed-name').val('');
                $('#kh-feed-url').val('');
                $('#kh-fw-feeds-status').text('');
                renderFeedsList();
            });

            $('#kh-wl-add').on('click', function() {
                const rawTarget = String($('#kh-wl-target').val() || '').trim();
                const rawNote = String($('#kh-wl-note').val() || '').trim();
                if (!isValidIpv4OrCidr(rawTarget)) {
                    $('#kh-fw-feeds-status').css('color', '#f87171').text(
                        isGerman ? 'Bitte gültige IPv4-Adresse oder CIDR (z. B. 1.2.3.4/24) eingeben.' : 'Please enter a valid IPv4 address or CIDR (e.g., 1.2.3.4/24).'
                    );
                    return;
                }
                if (workingWhitelist.some(w => w.target === rawTarget)) {
                    $('#kh-fw-feeds-status').css('color', '#fbbf24').text(
                        isGerman ? 'Diese IP/CIDR steht bereits auf der Whitelist.' : 'This IP/CIDR is already whitelisted.'
                    );
                    return;
                }
                workingWhitelist.push({
                    target: rawTarget,
                    note: rawNote,
                    enabled: true,
                    added: ''
                });
                hasUnsavedChange = true;
                $('#kh-wl-target').val('');
                $('#kh-wl-note').val('');
                $('#kh-fw-feeds-status').text('');
                renderWhitelist();
            });

            $('#kh-fw-feeds-save').on('click', function() {
                const $saveBtn = $(this);
                $saveBtn.prop('disabled', true).text(isGerman ? 'Prüfe & speichere...' : 'Checking & saving...');
                $('#kh-fw-feeds-status').css('color', textMuted).text('');

                $.ajax({
                    url: FEEDS_ENDPOINT,
                    method: 'POST',
                    contentType: 'application/json; charset=utf-8',
                    headers: feedsCsrfToken ? { 'X-CSRF-Token': feedsCsrfToken } : {},
                    data: JSON.stringify({
                        feeds: workingFeeds,
                        whitelist: workingWhitelist,
                        csrf_token: feedsCsrfToken
                    }),
                    dataType: 'json'
                }).done(function(res) {
                    if (res && res.ok && Array.isArray(res.feeds)) {
                        if (res.csrf_token) feedsCsrfToken = String(res.csrf_token);
                        cachedFeeds = res.feeds;
                        workingFeeds = res.feeds.map(item => Object.assign({}, item));
                        if (Array.isArray(res.whitelist)) {
                            cachedWhitelist = res.whitelist;
                            workingWhitelist = res.whitelist.map(item => Object.assign({}, item));
                        }
                        const activeCount = cachedFeeds.filter(f => f && f.enabled !== false).length;
                        $('#kh-fw-feeds-count-badge').text(`${activeCount}/${cachedFeeds.length}`);
                        if (hasUnsavedChange) {
                            loadlistUnlocked = true;
                            hasUnsavedChange = false;
                        }
                        renderFeedsList();
                        renderWhitelist();
                        $('#kh-fw-feeds-status').css('color', light ? '#15803d' : '#86efac').text(
                            isGerman ? 'Gespeichert' : 'Saved'
                        );
                    } else {
                        $('#kh-fw-feeds-status').css('color', '#f87171').text((res && res.error) ? res.error : 'Error');
                    }
                }).fail(function(jqXHR) {
                    const errMsg = (jqXHR.responseJSON && jqXHR.responseJSON.error)
                        ? jqXHR.responseJSON.error
                        : (isGerman ? 'Speichern fehlgeschlagen.' : 'Save failed.');
                    $('#kh-fw-feeds-status').css('color', '#f87171').text(errMsg);
                }).always(function() {
                    $saveBtn.prop('disabled', false).text(isGerman ? 'Speichern' : 'Save');
                });
            });

            $('#kh-fw-feeds-run').on('click', function() {
                const $runBtn = $(this);
                if ($runBtn.prop('disabled') || !loadlistUnlocked) return;

                loadlistUnlocked = false;
                syncRunButtonState();
                $('#kh-fw-feeds-status').css('color', light ? '#1d4ed8' : '#93c5fd').text(
                    isGerman ? 'Ausgelöst – läuft beim nächsten Timer-Lauf...' : 'Triggered – running on next timer tick...'
                );

                $.ajax({
                    url: FEEDS_ENDPOINT,
                    method: 'POST',
                    contentType: 'application/json; charset=utf-8',
                    headers: feedsCsrfToken ? { 'X-CSRF-Token': feedsCsrfToken } : {},
                    data: JSON.stringify({ action: 'trigger_loadlist', csrf_token: feedsCsrfToken }),
                    dataType: 'json'
                }).done(function(res) {
                    if (res && res.ok) {
                        let attempts = 0;
                        if (pollTimer) clearInterval(pollTimer);
                        pollTimer = setInterval(function() {
                            attempts++;
                            fetchFeedsMeta(function(meta) {
                                if (!meta) return;
                                if (Array.isArray(meta.feeds)) {
                                    workingFeeds = meta.feeds.map(item => Object.assign({}, item));
                                    renderFeedsList();
                                }
                                if (Array.isArray(meta.whitelist)) {
                                    workingWhitelist = meta.whitelist.map(item => Object.assign({}, item));
                                    renderWhitelist();
                                }
                                renderLastRunBox(meta.last_run || cachedLastRun);

                                if (meta.trigger_state === 'idle' || attempts >= 50) {
                                    clearInterval(pollTimer);
                                    pollTimer = null;
                                    updateAbuseStatus();
                                    $('#kh-fw-feeds-status').css('color', light ? '#15803d' : '#86efac').text(
                                        meta.trigger_state === 'idle'
                                            ? (isGerman ? 'Import fertig & aktualisiert' : 'Import finished & updated')
                                            : (isGerman ? 'Ausgelöst – wird beim nächsten Timer-Lauf abgearbeitet' : 'Triggered – will run on next timer tick')
                                    );
                                }
                            });
                        }, 1500);
                    } else {
                        $('#kh-fw-feeds-status').css('color', '#f87171').text((res && res.error) ? res.error : 'Error');
                        loadlistUnlocked = true;
                        syncRunButtonState();
                    }
                }).fail(function(jqXHR) {
                    const errMsg = (jqXHR.responseJSON && jqXHR.responseJSON.error)
                        ? jqXHR.responseJSON.error
                        : (isGerman ? 'Trigger fehlgeschlagen.' : 'Trigger failed.');
                    $('#kh-fw-feeds-status').css('color', '#f87171').text(errMsg);
                    loadlistUnlocked = true;
                    syncRunButtonState();
                });
            });

            function closeFeedsOverlay() {
                if (pollTimer) {
                    clearInterval(pollTimer);
                    pollTimer = null;
                }
                $(document).off('keydown.khFwFeedsEsc');
                $backdrop.remove();
                $overlay.remove();
            }

            $(document).on('keydown.khFwFeedsEsc', function(e) {
                if (e.key === 'Escape') closeFeedsOverlay();
            });
            $backdrop.on('click', closeFeedsOverlay);
            $('#kh-fw-feeds-close').on('click', closeFeedsOverlay);
        }

        function updateAbuseStatus() {
            syncHeaderButtonTheme();
            $.get('f2b_status.txt?_=' + Date.now(), function(rawText) {
                let parts = rawText.split('|');

                let ips = '0';
                let total = '0 Bytes';
                let daily = '0 Bytes';
                let packets = '0';
                let upd = '-';

                try {
                    if (parts.length >= 4) {
                        ips = parts[0].replace(/[^0-9]/g, '');
                        total = parts[1].replace('Gesamt:', '').trim();

                        let dailyPart = parts[2];
                        if (dailyPart && dailyPart.includes(':')) {
                            daily = dailyPart.split(':')[1].replace('(Pakete', '').trim();
                        }

                        let packetMatch = rawText.match(/Pakete:\s*([0-9]+)/);
                        if (packetMatch) {
                            packets = packetMatch[1];
                        }

                        let updMatch = rawText.match(/Upd:\s*(.*)/);
                        if (updMatch) {
                            upd = updMatch[1].trim();
                        }
                    } else {
                        ips = rawText;
                    }
                } catch (e) {
                    console.error("Fehler beim Parsen des Status:", e);
                }

                const light = isLightThemeActive();
                const cBlue   = light ? '#1d4ed8' : '#3273dc';
                const cGreen  = light ? '#15803d' : '#48c774';
                const cYellow = light ? '#b45309' : '#ffdd57';
                const cRed    = light ? '#dc2626' : '#ff3860';
                const bgAlpha = light ? '0.08' : '0.05';

                let html = `
                    <div class="column is-12-mobile is-4-tablet">
                        <div class="p-5" style="background: rgba(50, 115, 220, ${bgAlpha}); border-radius: 6px; border-left: 4px solid ${cBlue};">
                            <div class="is-size-7 has-text-grey text-uppercase"><i class="fas fa-ban mr-1"></i> ${txt.ips}</div>
                            <div class="is-size-4 has-text-weight-bold mt-2" style="color: ${cBlue}; padding-left: 15px !important;">${ips}</div>
                        </div>
                    </div>
                    <div class="column is-12-mobile is-4-tablet">
                        <div class="p-5" style="background: rgba(72, 199, 116, ${bgAlpha}); border-radius: 6px; border-left: 4px solid ${cGreen};">
                            <div class="is-size-7 has-text-grey text-uppercase"><i class="fas fa-database mr-1"></i> ${txt.total}</div>
                            <div class="is-size-4 has-text-weight-bold mt-2" style="color: ${cGreen}; padding-left: 15px !important;">${total}</div>
                        </div>
                    </div>
                    <div class="column is-12-mobile is-4-tablet">
                        <div class="p-5" style="background: rgba(217, 119, 6, ${bgAlpha}); border-radius: 6px; border-left: 4px solid ${cYellow};">
                            <div class="is-size-7 has-text-grey text-uppercase"><i class="fas fa-chart-line mr-1"></i> ${txt.daily}</div>
                            <div class="is-size-4 has-text-weight-bold mt-2" style="color: ${cYellow}; padding-left: 15px !important;">${daily}</div>
                        </div>
                    </div>
                    <div class="column is-12">
                        <div class="p-5" style="background: rgba(255, 56, 96, ${bgAlpha}); border-radius: 6px; border-left: 4px solid ${cRed};">
                            <div class="is-size-7 has-text-grey text-uppercase"><i class="fas fa-box mr-1"></i> ${txt.packets}</div>
                            <div class="is-size-4 has-text-weight-bold mt-2" style="color: ${cRed}; padding-left: 15px !important;">${packets}</div>
                        </div>
                    </div>
                    <div class="column is-12 pt-0 pb-0" id="kh-fw-status-footer-wrap" data-upd="${escapeHtml(upd)}">
                        ${renderFooterHtml(upd)}
                    </div>
                `;

                $('#abuseipdb-status-content').html(html);
            }).fail(function() {
                let errText = isGerman ? "Status-Datei konnte nicht geladen werden." : "Could not load status file.";
                $('#abuseipdb-status-content').html(`<div class="column is-12 has-text-danger">${errText}</div>`);
            });
        }

        $abuseBox.on('click', '#kh-fw-open-feeds-btn', function(e) {
            e.preventDefault();
            openFeedsOverlay();
        });

        fetchFeedsMeta();
        updateAbuseStatus();
        setInterval(updateAbuseStatus, 60000);
    });
}
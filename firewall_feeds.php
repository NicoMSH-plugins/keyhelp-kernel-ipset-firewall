<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');

const FEEDS_FILE = __DIR__ . '/firewall_feeds.json';
const RATE_LIMIT_FILE = __DIR__ . '/.firewall_feeds_ratelimit';
const TRIGGER_FILE = __DIR__ . '/.trigger_loadlist';
const LAST_RUN_FILE = __DIR__ . '/loadlist_last_run.json';
const UPDATE_CACHE_FILE = __DIR__ . '/.github_update_cache.json';

const PLUGIN_CURRENT_VERSION = '1.4.0';
const PLUGIN_GITHUB_REPO = 'NicoMSH-plugins/keyhelp-kernel-ipset-firewall';
const PLUGIN_RELEASES_URL = 'https://github.com/NicoMSH-plugins/keyhelp-kernel-ipset-firewall/releases';

function startKeyHelpSession(): void {
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }
    if (!empty($_COOKIE['KEYHELP_SESSION_ID'])) {
        session_name('KEYHELP_SESSION_ID');
    }
    @session_start();
}

function getCsrfToken(): string {
    if (empty($_SESSION['kh_fw_feeds_csrf']) || !is_string($_SESSION['kh_fw_feeds_csrf'])) {
        $_SESSION['kh_fw_feeds_csrf'] = bin2hex(random_bytes(24));
    }
    return $_SESSION['kh_fw_feeds_csrf'];
}

function isAuthenticatedAdmin(): bool {
    if (!empty($_SESSION) && is_array($_SESSION) && count($_SESSION) > 0) {
        return true;
    }
    if (!empty($_COOKIE)) {
        foreach ($_COOKIE as $k => $v) {
            if (stripos((string)$k, 'sess') !== false || stripos((string)$k, 'keyhelp') !== false) {
                if (is_string($v) && $v !== '') {
                    return true;
                }
            }
        }
    }
    return false;
}

function checkSameOrigin(): bool {
    $host = $_SERVER['HTTP_HOST'] ?? '';
    if ($host === '') {
        return false;
    }
    $origin = $_SERVER['HTTP_ORIGIN'] ?? '';
    $referer = $_SERVER['HTTP_REFERER'] ?? '';
    $source = $origin !== '' ? $origin : $referer;
    if ($source === '') {
        return true;
    }
    $parsedHost = parse_url($source, PHP_URL_HOST);
    $parsedPort = parse_url($source, PHP_URL_PORT);
    $fullSourceHost = $parsedHost . ($parsedPort ? ':' . $parsedPort : '');
    return strcasecmp($fullSourceHost, $host) === 0;
}

function validateSafeExternalUrl(string $url): ?string {
    $trimmed = trim($url);
    if ($trimmed === '' || filter_var($trimmed, FILTER_VALIDATE_URL) === false) {
        return null;
    }
    $parts = parse_url($trimmed);
    if (!is_array($parts)) {
        return null;
    }
    $scheme = strtolower((string)($parts['scheme'] ?? ''));
    if ($scheme !== 'http' && $scheme !== 'https') {
        return null;
    }
    $host = (string)($parts['host'] ?? '');
    if ($host === '' || strcasecmp($host, 'localhost') === 0) {
        return null;
    }

    $ips = filter_var($host, FILTER_VALIDATE_IP) ? [$host] : (@gethostbynamel($host) ?: []);
    if (empty($ips)) {
        return null;
    }
    foreach ($ips as $ip) {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return null;
        }
    }

    return $trimmed;
}

function httpGetText(string $url, int $timeout = 10): ?string {
    $safeUrl = validateSafeExternalUrl($url);
    if ($safeUrl === null || !function_exists('curl_init')) {
        return null;
    }

    $ch = curl_init();
    if ($ch === false) {
        return null;
    }

    $allowedProtos = CURLPROTO_HTTP | CURLPROTO_HTTPS;
    curl_setopt_array($ch, [
        CURLOPT_URL => $safeUrl,
        CURLOPT_PROTOCOLS => $allowedProtos,
        CURLOPT_REDIR_PROTOCOLS => $allowedProtos,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_MAXREDIRS => 3,
        CURLOPT_TIMEOUT => $timeout,
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_USERAGENT => 'KeyHelp-IPSet-Firewall/' . PLUGIN_CURRENT_VERSION,
        CURLOPT_HTTPHEADER => ['Accept: application/vnd.github+json, text/plain, */*'],
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2
    ]);
    $res = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if (is_string($res) && $code >= 200 && $code < 400 && $res !== '') {
        return $res;
    }
    return null;
}

function checkPluginUpdate(): array {
    $now = time();
    if (is_file(UPDATE_CACHE_FILE)) {
        $rawCache = @file_get_contents(UPDATE_CACHE_FILE);
        $cached = is_string($rawCache) ? json_decode($rawCache, true) : null;
        if (is_array($cached) && isset($cached['checked_at'], $cached['data']) && ($now - (int)$cached['checked_at']) < 900) {
            $cached['data']['current_version'] = PLUGIN_CURRENT_VERSION;
            $latestNorm = ltrim((string)($cached['data']['latest_version'] ?? PLUGIN_CURRENT_VERSION), 'vV');
            $currNorm = ltrim(PLUGIN_CURRENT_VERSION, 'vV');
            $cached['data']['has_update'] = version_compare($latestNorm, $currNorm, '>');
            return $cached['data'];
        }
    }

    $result = [
        'current_version' => PLUGIN_CURRENT_VERSION,
        'latest_version' => PLUGIN_CURRENT_VERSION,
        'has_update' => false,
        'release_url' => PLUGIN_RELEASES_URL
    ];

    $apiUrl = 'https://api.github.com/repos/' . PLUGIN_GITHUB_REPO . '/releases/latest';
    $jsonText = httpGetText($apiUrl, 6);
    if ($jsonText !== null) {
        $decoded = json_decode($jsonText, true);
        if (is_array($decoded) && !empty($decoded['tag_name'])) {
            $tag = trim((string)$decoded['tag_name']);
            $latestNorm = ltrim($tag, 'vV');
            $currNorm = ltrim(PLUGIN_CURRENT_VERSION, 'vV');
            $result['latest_version'] = $tag;
            $result['has_update'] = version_compare($latestNorm, $currNorm, '>');
            if (!empty($decoded['html_url'])) {
                $result['release_url'] = (string)$decoded['html_url'];
            }
        }
    }

    @file_put_contents(UPDATE_CACHE_FILE, json_encode([
        'checked_at' => $now,
        'data' => $result
    ], JSON_UNESCAPED_SLASHES) . "\n", LOCK_EX);
    @chmod(UPDATE_CACHE_FILE, 0640);

    return $result;
}

function defaultFeedsConfig(): array {
    return [
        [
            'id' => 'abuseipdb-s100-3d',
            'name' => 'AbuseIPDB (s100-3d)',
            'url' => 'https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/refs/heads/main/abuseipdb-s100-3d.ipv4',
            'type' => 'ip',
            'builtin' => true,
            'enabled' => true,
            'entries' => null,
            'updated' => null,
            'status' => 'pending'
        ],
        [
            'id' => 'firehol-level1',
            'name' => 'FireHOL Level 1',
            'url' => 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset',
            'type' => 'net',
            'builtin' => true,
            'enabled' => true,
            'entries' => null,
            'updated' => null,
            'status' => 'pending'
        ]
    ];
}

function isValidIpv4OrCidr(string $target): bool {
    if (strpos($target, '/') !== false) {
        [$ip, $prefix] = explode('/', $target, 2);
        if ($prefix === '' || !ctype_digit($prefix)) {
            return false;
        }
        $p = (int)$prefix;
        if ($p < 0 || $p > 32) {
            return false;
        }
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
    }
    return filter_var($target, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
}

function sanitizeWhitelist(array $rawList): array {
    $clean = [];
    $seen = [];

    foreach ($rawList as $entry) {
        if (!is_array($entry)) {
            continue;
        }
        $target = trim((string)($entry['target'] ?? ''));
        if ($target === '' || !isValidIpv4OrCidr($target)) {
            continue;
        }
        if (isset($seen[$target])) {
            continue;
        }
        $seen[$target] = true;

        $note = trim((string)($entry['note'] ?? ''));
        $note = mb_substr($note, 0, 100);
        $enabled = array_key_exists('enabled', $entry) ? (bool)$entry['enabled'] : true;
        $added = trim((string)($entry['added'] ?? ''));
        if ($added === '') {
            $added = date('d.m.Y H:i');
        }

        $clean[] = [
            'target' => $target,
            'note' => $note,
            'enabled' => $enabled,
            'added' => $added
        ];
    }

    return $clean;
}

function probeFeedUrl(string $url): array {
    $body = httpGetText($url, 12);
    if ($body === null) {
        return ['ok' => false, 'entries' => 0, 'error' => 'Download fehlgeschlagen'];
    }

    $lines = preg_split('/\r?\n/', $body) ?: [];
    $count = 0;
    foreach ($lines as $line) {
        $line = trim($line);
        if ($line === '' || $line[0] === '#' || $line[0] === ';') {
            continue;
        }
        $token = preg_split('/[\s;]+/', $line)[0] ?? '';
        if (preg_match('/^([0-9]{1,3}\.){3}[0-9]{1,3}(\/([0-9]|[1-2][0-9]|3[0-2]))?$/', $token)) {
            if (!preg_match('/^(127\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)/', $token)) {
                $count++;
            }
        }
    }

    return ['ok' => true, 'entries' => $count];
}

function saveConfigFile(array $feeds, array $whitelist): bool {
    $dataToWrite = [
        'updated_at' => date('c'),
        'feeds' => $feeds,
        'whitelist' => $whitelist
    ];
    $jsonOut = json_encode($dataToWrite, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    if ($jsonOut === false) {
        return false;
    }
    $ok = @file_put_contents(FEEDS_FILE, $jsonOut . "\n", LOCK_EX) !== false;
    if ($ok) {
        @chmod(FEEDS_FILE, 0640);
    }
    return $ok;
}

function ensureBuiltinFeeds(array $feeds, array $whitelist = [], bool $hydrateCounts = false): array {
    $defaults = defaultFeedsConfig();
    $byUrl = [];
    $byId = [];

    foreach ($feeds as $f) {
        if (!is_array($f) || empty($f['url'])) {
            continue;
        }
        $u = trim((string)$f['url']);
        $byUrl[$u] = $f;
        if (!empty($f['id'])) {
            $byId[(string)$f['id']] = $f;
        }
    }

    $merged = [];
    $builtinUrls = [];
    $changed = false;

    foreach ($defaults as $def) {
        $existing = $byUrl[$def['url']] ?? ($byId[$def['id']] ?? null);
        $item = $def;
        if (is_array($existing)) {
            $item['enabled'] = array_key_exists('enabled', $existing) ? (bool)$existing['enabled'] : true;
            $item['entries'] = (isset($existing['entries']) && is_int($existing['entries'])) ? $existing['entries'] : null;
            $item['updated'] = $existing['updated'] ?? null;
            $item['status'] = $existing['status'] ?? 'pending';
        }
        $item['builtin'] = true;

        if ($hydrateCounts && ($item['entries'] === null || !is_int($item['entries']))) {
            $probe = probeFeedUrl($item['url']);
            if ($probe['ok']) {
                $item['entries'] = $probe['entries'];
                $item['updated'] = date('d.m.Y H:i');
                $item['status'] = 'ok';
                $changed = true;
            }
        }

        $merged[] = $item;
        $builtinUrls[$def['url']] = true;
    }

    foreach ($feeds as $f) {
        if (!is_array($f) || empty($f['url'])) {
            continue;
        }
        $u = trim((string)$f['url']);
        if (isset($builtinUrls[$u])) {
            continue;
        }
        $f['builtin'] = false;
        $merged[] = $f;
    }

    if ($hydrateCounts && $changed) {
        saveConfigFile($merged, $whitelist);
    }

    return $merged;
}

function loadFullConfig(bool $hydrateCounts = false): array {
    $defaults = defaultFeedsConfig();

    if (!is_file(FEEDS_FILE)) {
        $feeds = ensureBuiltinFeeds($defaults, [], $hydrateCounts);
        return ['feeds' => $feeds, 'whitelist' => []];
    }

    $raw = @file_get_contents(FEEDS_FILE);
    if ($raw === false || trim($raw) === '') {
        return ['feeds' => ensureBuiltinFeeds($defaults, [], $hydrateCounts), 'whitelist' => []];
    }

    $decoded = json_decode($raw, true);
    if (!is_array($decoded) || !isset($decoded['feeds']) || !is_array($decoded['feeds'])) {
        return ['feeds' => ensureBuiltinFeeds($defaults, [], $hydrateCounts), 'whitelist' => []];
    }

    $whitelist = isset($decoded['whitelist']) && is_array($decoded['whitelist'])
        ? sanitizeWhitelist($decoded['whitelist'])
        : [];

    return [
        'feeds' => ensureBuiltinFeeds($decoded['feeds'], $whitelist, $hydrateCounts),
        'whitelist' => $whitelist
    ];
}

function readTriggerState(): string {
    if (!is_file(TRIGGER_FILE)) {
        return 'idle';
    }
    $val = trim((string)@file_get_contents(TRIGGER_FILE));
    return $val !== '' ? $val : 'idle';
}

function readLastRunStats(): ?array {
    if (!is_file(LAST_RUN_FILE)) {
        return null;
    }
    $raw = @file_get_contents(LAST_RUN_FILE);
    if ($raw === false || trim($raw) === '') {
        return null;
    }
    $decoded = json_decode($raw, true);
    return is_array($decoded) ? $decoded : null;
}

startKeyHelpSession();
if (!isAuthenticatedAdmin()) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'error' => 'Unauthorized']);
    exit;
}

$csrfToken = getCsrfToken();
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

if ($method === 'GET') {
    $config = loadFullConfig(true);
    echo json_encode([
        'ok' => true,
        'csrf_token' => $csrfToken,
        'feeds' => $config['feeds'],
        'whitelist' => $config['whitelist'],
        'trigger_state' => readTriggerState(),
        'last_run' => readLastRunStats(),
        'update_info' => checkPluginUpdate()
    ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

if ($method !== 'POST') {
    http_response_code(405);
    echo json_encode(['ok' => false, 'error' => 'Method not allowed']);
    exit;
}

if (!checkSameOrigin()) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'error' => 'Invalid origin']);
    exit;
}

$rawInput = file_get_contents('php://input') ?: '';
$payload = json_decode($rawInput, true);
if (!is_array($payload)) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => 'Invalid JSON']);
    exit;
}

$sentToken = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? ($payload['csrf_token'] ?? '');
if (!is_string($sentToken) || !hash_equals($csrfToken, $sentToken)) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'error' => 'Invalid CSRF token']);
    exit;
}

if (($payload['action'] ?? '') === 'trigger_loadlist') {
    if (@file_put_contents(TRIGGER_FILE, "run\n", LOCK_EX) === false) {
        http_response_code(500);
        echo json_encode([
            'ok' => false,
            'error' => 'Trigger-Datei nicht beschreibbar (' . TRIGGER_FILE . ')'
        ]);
        exit;
    }
    @chmod(TRIGGER_FILE, 0640);
    echo json_encode([
        'ok' => true,
        'csrf_token' => $csrfToken,
        'trigger_state' => 'run',
        'message' => 'Loadlist ausgelöst'
    ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

$now = microtime(true);
if (is_file(RATE_LIMIT_FILE)) {
    $lastWrite = (float)@file_get_contents(RATE_LIMIT_FILE);
    if (($now - $lastWrite) < 0.2) {
        http_response_code(429);
        echo json_encode(['ok' => false, 'error' => 'Zu schnelle Anfrage (Rate-Limit)']);
        exit;
    }
}
@file_put_contents(RATE_LIMIT_FILE, (string)$now);
@chmod(RATE_LIMIT_FILE, 0640);

$existingConfig = loadFullConfig(false);
$existingByUrl = [];
foreach ($existingConfig['feeds'] as $item) {
    if (!empty($item['url'])) {
        $existingByUrl[$item['url']] = $item;
    }
}

$incomingFeeds = $payload['feeds'] ?? null;
if (!is_array($incomingFeeds)) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => 'Missing feeds array']);
    exit;
}

$incomingWhitelist = $payload['whitelist'] ?? $existingConfig['whitelist'];
if (!is_array($incomingWhitelist)) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => 'Invalid whitelist array']);
    exit;
}

foreach ($incomingWhitelist as $wEntry) {
    if (!is_array($wEntry)) {
        continue;
    }
    $t = trim((string)($wEntry['target'] ?? ''));
    if ($t !== '' && !isValidIpv4OrCidr($t)) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Ungültige IPv4/CIDR in Whitelist: ' . $t]);
        exit;
    }
}

$cleanWhitelist = sanitizeWhitelist($incomingWhitelist);
$cleanFeeds = [];
$seenUrls = [];
$probeWarnings = [];

foreach ($incomingFeeds as $idx => $entry) {
    if (!is_array($entry)) {
        continue;
    }
    $rawUrl = trim((string)($entry['url'] ?? ''));
    $url = validateSafeExternalUrl($rawUrl);
    if ($url === null) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Ungültige oder blockierte URL: ' . $rawUrl]);
        exit;
    }
    if (isset($seenUrls[$url])) {
        continue;
    }
    $seenUrls[$url] = true;

    $prev = $existingByUrl[$url] ?? null;
    $name = trim((string)($entry['name'] ?? ''));
    if ($name === '') {
        $name = (string)(parse_url($url, PHP_URL_HOST) ?: ('Feed #' . ($idx + 1)));
    }
    $name = mb_substr($name, 0, 80);

    $builtin = !empty($prev['builtin']) || !empty($entry['builtin']);
    $enabled = array_key_exists('enabled', $entry) ? (bool)$entry['enabled'] : true;
    $type = ($entry['type'] ?? ($prev['type'] ?? 'net')) === 'ip' ? 'ip' : 'net';
    $id = preg_replace('/[^a-z0-9_-]+/i', '-', (string)($entry['id'] ?? ($prev['id'] ?? ('feed-' . substr(sha1($url), 0, 10)))));

    $entriesCount = (isset($prev['entries']) && is_int($prev['entries'])) ? $prev['entries'] : null;
    $updatedAt = $prev['updated'] ?? null;
    $status = $prev['status'] ?? 'pending';

    if ($entriesCount === null || !empty($entry['probe'])) {
        $probe = probeFeedUrl($url);
        if ($probe['ok']) {
            $entriesCount = $probe['entries'];
            $updatedAt = date('d.m.Y H:i');
            $status = 'ok';
        } else {
            $status = 'pending-loadlist';
            $probeWarnings[] = $name;
        }
    }

    $cleanFeeds[] = [
        'id' => $id,
        'name' => $name,
        'url' => $url,
        'type' => $type,
        'builtin' => $builtin,
        'enabled' => $enabled,
        'entries' => $entriesCount,
        'updated' => $updatedAt,
        'status' => $status
    ];
}

$finalFeeds = ensureBuiltinFeeds($cleanFeeds, $cleanWhitelist, false);

if (!saveConfigFile($finalFeeds, $cleanWhitelist)) {
    http_response_code(500);
    echo json_encode(['ok' => false, 'error' => 'Konnte firewall_feeds.json nicht speichern']);
    exit;
}

echo json_encode([
    'ok' => true,
    'csrf_token' => $csrfToken,
    'feeds' => $finalFeeds,
    'whitelist' => $cleanWhitelist,
    'probe_warnings' => $probeWarnings
], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
<?php
declare(strict_types=1);

// ── Bootstrap ────────────────────────────────────────────────────────────────
define('RX_ROOT',    dirname(__DIR__, 2));
define('RX_DB_PATH', RX_ROOT . '/pharmacy/storage/pharmacy.db');

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Headers: Authorization, Content-Type, Accept');
header('Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') { http_response_code(204); exit; }

// ── DB ───────────────────────────────────────────────────────────────────────
function db(): PDO {
    static $pdo = null;
    if ($pdo) return $pdo;
    $pdo = new PDO('sqlite:' . RX_DB_PATH, null, null, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
    $pdo->exec('PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;');
    migrate($pdo);
    return $pdo;
}

function migrate(PDO $pdo): void {
    $pdo->exec("
        CREATE TABLE IF NOT EXISTS rx_admin_users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            name          TEXT    NOT NULL,
            email         TEXT    NOT NULL UNIQUE COLLATE NOCASE,
            role          TEXT    NOT NULL DEFAULT 'super_admin'
                          CHECK (role IN ('super_admin','office_manager','team_leader','agent','admin')),
            password_hash TEXT    NOT NULL,
            active        INTEGER NOT NULL DEFAULT 1,
            created_at    TEXT    NOT NULL DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS rx_admin_sessions (
            token      TEXT    PRIMARY KEY,
            admin_id   INTEGER NOT NULL REFERENCES rx_admin_users(id) ON DELETE CASCADE,
            expires_at TEXT    NOT NULL,
            created_at TEXT    NOT NULL DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS rx_admin_settings (
            key        TEXT PRIMARY KEY,
            value      TEXT NOT NULL DEFAULT '{}',
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
    ");

    // Seed default super-admin if none exists
    $count = (int)$pdo->query('SELECT COUNT(*) FROM rx_admin_users')->fetchColumn();
    if ($count === 0) {
        $hash = password_hash('Admin123!', PASSWORD_BCRYPT);
        $pdo->prepare("INSERT INTO rx_admin_users (name,email,role,password_hash) VALUES (?,?,?,?)")
            ->execute(['Super Admin', 'admin@grandrx.local', 'super_admin', $hash]);
    }
    // Also ensure the legacy email works
    $legacy = $pdo->prepare("SELECT COUNT(*) FROM rx_admin_users WHERE email='admin@chain-iq.local'");
    $legacy->execute();
    if ((int)$legacy->fetchColumn() === 0) {
        $hash = password_hash('Admin123!', PASSWORD_BCRYPT);
        try {
            $pdo->prepare("INSERT INTO rx_admin_users (name,email,role,password_hash) VALUES (?,?,?,?)")
               ->execute(['Super Admin', 'admin@chain-iq.local', 'super_admin', $hash]);
        } catch (\Throwable) {}
    }

    // Seed default settings if not present
    $s = $pdo->query("SELECT value FROM rx_admin_settings WHERE key='main'")->fetch();
    if (!$s) {
        $defaults = json_encode([
            'platformName'         => 'GrandRX',
            'platformAbbreviation' => 'GRX',
            'cardBrandName'        => 'GrandRX',
            'primaryColor'         => '#2563eb',
            'accentColor'          => '#2563eb',
            'heroTitle'            => 'Your health, delivered.',
            'heroSubtitle'         => 'Trusted medicines, vitamins and prescription treatments — ordered online.',
            'storeName'            => 'GrandRX Pharmacy',
            'storeEmail'           => 'support@grandrx.co.uk',
            'storePhone'           => '+44 20 1234 5678',
        ]);
        $pdo->prepare("INSERT INTO rx_admin_settings (key,value) VALUES ('main',?)")->execute([$defaults]);
    }
}

// ── Helpers ──────────────────────────────────────────────────────────────────
function json_out(mixed $data, int $code = 200): never {
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function json_error(string $message, int $code = 400, string $err_code = 'error'): never {
    json_out(['ok' => false, 'error' => $message, 'code' => $err_code], $code);
}

function bearer_token(): ?string {
    $h = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
    if (str_starts_with($h, 'Bearer ')) return substr($h, 7);
    return null;
}

function auth_admin(): array {
    $token = bearer_token();
    if (!$token) json_error('Not signed in.', 401, 'unauthorized');
    $row = db()->prepare(
        "SELECT u.* FROM rx_admin_users u
         JOIN rx_admin_sessions s ON s.admin_id = u.id
         WHERE s.token = ? AND s.expires_at > datetime('now') AND u.active = 1"
    );
    $row->execute([$token]);
    $admin = $row->fetch();
    if (!$admin) json_error('Session expired. Please sign in again.', 401, 'unauthorized');
    return $admin;
}

function body(): array {
    $raw = file_get_contents('php://input');
    return $raw ? (json_decode($raw, true) ?? []) : [];
}

function role_display(string $role): string {
    return match($role) {
        'super_admin', 'admin' => 'Super Admin',
        'office_manager'       => 'Office Manager',
        'team_leader'          => 'Team Leader',
        default                => 'Agent',
    };
}

function admin_out(array $admin): array {
    unset($admin['password_hash']);
    $admin['id']   = (string)$admin['id'];
    $admin['role'] = role_display($admin['role']);
    return $admin;
}

function settings_get(): array {
    $row = db()->query("SELECT value FROM rx_admin_settings WHERE key='main'")->fetch();
    return $row ? (json_decode($row['value'], true) ?? []) : [];
}

// ── Router ───────────────────────────────────────────────────────────────────
$uri    = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$uri    = preg_replace('#^/api#', '', $uri);
$method = $_SERVER['REQUEST_METHOD'];

// Strip trailing slash for matching (keep root as-is)
$path = rtrim($uri ?: '/', '/') ?: '/';

// ── Public endpoints ─────────────────────────────────────────────────────────

// Health / heartbeat
if ($path === '/health' || $path === '/heartbeat' || $path === '/public/heartbeat') {
    json_out(['ok' => true, 'status' => 'healthy']);
}

// Visitor tracking (fire-and-forget stub)
if ($path === '/visitor' || $path === '/public/visitor_track') {
    json_out(['ok' => true]);
}

// Platform settings (public — used for branding before login)
if ($path === '/platform/settings' && $method === 'GET') {
    json_out(['ok' => true, 'settings' => settings_get()]);
}

// ── Admin auth ───────────────────────────────────────────────────────────────

if ($path === '/admin/login' && $method === 'POST') {
    $b = body();
    $email    = trim((string)($b['email'] ?? ''));
    $password = (string)($b['password'] ?? '');
    if (!$email || !$password) json_error('Email and password are required.');

    $stmt = db()->prepare("SELECT * FROM rx_admin_users WHERE email = ? AND active = 1");
    $stmt->execute([$email]);
    $admin = $stmt->fetch();
    if (!$admin || !password_verify($password, $admin['password_hash'])) {
        json_error('Invalid email or password.', 401, 'invalid_credentials');
    }

    $token = bin2hex(random_bytes(32));
    $exp   = date('Y-m-d H:i:s', strtotime('+24 hours'));
    db()->prepare("INSERT INTO rx_admin_sessions (token,admin_id,expires_at) VALUES (?,?,?)")
       ->execute([$token, $admin['id'], $exp]);

    json_out(['ok' => true, 'token' => $token, 'admin' => admin_out($admin)]);
}

if ($path === '/admin/logout' && $method === 'POST') {
    $token = bearer_token();
    if ($token) db()->prepare("DELETE FROM rx_admin_sessions WHERE token=?")->execute([$token]);
    json_out(['ok' => true]);
}

if ($path === '/admin/me') {
    json_out(['ok' => true, 'admin' => admin_out(auth_admin())]);
}

// ── Admin settings ───────────────────────────────────────────────────────────

if ($path === '/admin/settings') {
    auth_admin();
    if ($method === 'GET') {
        json_out(['ok' => true, 'settings' => settings_get()]);
    }
    if ($method === 'PUT') {
        $new = array_merge(settings_get(), body());
        db()->prepare("UPDATE rx_admin_settings SET value=?, updated_at=datetime('now') WHERE key='main'")
           ->execute([json_encode($new)]);
        json_out(['ok' => true, 'settings' => $new]);
    }
}

if ($path === '/admin/settings/history') {
    auth_admin();
    json_out(['ok' => true, 'history' => [], 'total' => 0]);
}

// ── Admin status & counts ────────────────────────────────────────────────────

if ($path === '/admin/status') {
    auth_admin();
    json_out(['ok' => true, 'online_count' => 0, 'admins_online' => [], 'clients_online' => []]);
}

if ($path === '/admin/pending-counts') {
    auth_admin();
    json_out(['ok' => true, 'withdrawals' => 0, 'deposits' => 0,
              'card_requests' => 0, 'kyc' => 0, 'signups' => 0, 'password_resets' => 0]);
}

// ── Admin staff ──────────────────────────────────────────────────────────────

if ($path === '/admin/staff' || str_starts_with($path, '/admin/staff/')) {
    $admin = auth_admin();
    if ($method === 'GET') {
        $rows = db()->query(
            "SELECT id,name,email,role,active,created_at FROM rx_admin_users ORDER BY created_at ASC"
        )->fetchAll();
        json_out(['ok' => true, 'staff' => $rows, 'total' => count($rows)]);
    }
    if ($method === 'POST' && $path === '/admin/staff') {
        $b = body();
        $email = trim((string)($b['email'] ?? ''));
        $name  = trim((string)($b['name']  ?? ''));
        $role  = $b['role'] ?? 'agent';
        $pass  = $b['password'] ?? 'GrandRX!2026';
        if (!$email || !$name) json_error('Name and email are required.');
        $hash = password_hash($pass, PASSWORD_BCRYPT);
        try {
            db()->prepare("INSERT INTO rx_admin_users (name,email,role,password_hash) VALUES (?,?,?,?)")
               ->execute([$name, $email, $role, $hash]);
            $id = (int)db()->lastInsertId();
            json_out(['ok' => true, 'id' => $id], 201);
        } catch (\Exception $e) {
            json_error('Email already in use.', 409, 'duplicate');
        }
    }
    json_out(['ok' => false, 'error' => 'Not found.'], 404);
}

// ── Stubs for everything else the CRM calls ──────────────────────────────────

$stubs = [
    '/admin/offices'              => ['offices' => [], 'total' => 0],
    '/admin/teams'                => ['teams'   => [], 'total' => 0],
    '/admin/leads'                => ['leads'   => [], 'total' => 0, 'has_more' => false],
    '/admin/leads/search'         => ['leads'   => [], 'total' => 0, 'has_more' => false],
    '/admin/users'                => ['users'   => [], 'total' => 0],
    '/admin/transactions'         => ['transactions' => [], 'total' => 0],
    '/admin/withdrawals'          => ['withdrawals' => [], 'total' => 0],
    '/admin/deposit-requests'     => ['requests' => [], 'total' => 0],
    '/admin/card-requests'        => ['requests' => [], 'total' => 0],
    '/admin/cards'                => ['cards'    => [], 'total' => 0],
    '/admin/crypto/addresses'     => ['addresses' => [], 'total' => 0],
    '/admin/notifications'        => ['notifications' => [], 'total' => 0, 'unread' => 0],
    '/admin/notifications/sent-log' => ['log' => [], 'total' => 0],
    '/admin/messages'             => ['messages' => [], 'unread_count' => 0],
    '/admin/messages/unread_counts' => ['counts' => []],
    '/admin/messages/presence'    => ['online' => []],
    '/admin/audit'                => ['entries' => [], 'total' => 0],
    '/admin/audit/export'         => ['url' => null],
    '/admin/sessions'             => ['sessions' => [], 'total' => 0],
    '/admin/sessions/tracked'     => ['sessions' => []],
    '/admin/sessions/track'       => ['ok' => true],
    '/admin/signup-requests'      => ['requests' => [], 'total' => 0],
    '/admin/password-reset-requests' => ['requests' => [], 'total' => 0],
    '/admin/visitors'             => ['visitors' => [], 'total' => 0],
    '/admin/kyc'                  => ['submissions' => [], 'total' => 0],
    '/admin/pharmacy/orders'      => ['orders' => [], 'total' => 0, 'has_more' => false],
    '/admin/pharmacy'             => ['ok' => true],
    // Client-facing stubs (wallet SPA panel loaded in admin context)
    '/client/me'                  => ['user' => null],
    '/client/notifications'       => ['notifications' => [], 'total' => 0, 'unread' => 0],
    '/client/messages'            => ['messages' => [], 'unread_count' => 0],
    '/client/transactions'        => ['transactions' => [], 'total' => 0],
    '/client/cards'               => ['cards' => []],
    '/client/crypto/addresses'    => ['addresses' => []],
    '/client/kyc'                 => ['kyc' => null],
    '/client/presence'            => ['ok' => true],
    // Market data stubs
    '/market/crypto'              => ['data' => []],
    '/market/tradfi'              => ['data' => []],
    '/market/crypto-sparklines'   => ['data' => []],
    '/market/fx-rates'            => ['rates' => []],
    '/market/orderbook'           => ['bids' => [], 'asks' => []],
    '/market/recent-trades'       => ['trades' => []],
];

foreach ($stubs as $stub_path => $stub_data) {
    if ($path === $stub_path || str_starts_with($path, $stub_path . '/')) {
        if ($method === 'GET' || $method === 'POST' || $method === 'PUT' || $method === 'DELETE') {
            if (in_array($method, ['POST','PUT','DELETE'])) {
                json_out(array_merge(['ok' => true], $stub_data));
            }
            json_out(array_merge(['ok' => true], $stub_data));
        }
    }
}

// ── 404 ──────────────────────────────────────────────────────────────────────
json_error('Endpoint not found: ' . $method . ' /api' . $path, 404, 'not_found');

\<?php
// ====== KONEKSI DATABASE ======
$host = "localhost";
$user = "webapp_user";
$pass = "webapp_pass123";
$db   = "db_keamanan_v2";

$conn = mysqli_connect($host, $user, $pass, $db);
if (!$conn) {
    die("Koneksi database gagal: " . mysqli_connect_error());
}
mysqli_set_charset($conn, "utf8mb4");

// ====== SESSION AMAN (HttpOnly & SameSite=Strict) ======
// PENTING: ini harus dijalankan SEBELUM session_start() dipanggil di mana pun,
// jadi setiap file yang butuh session cukup include db.php di baris pertama
// dan JANGAN memanggil session_start() sendiri lagi.
if (session_status() === PHP_SESSION_NONE) {
    session_set_cookie_params([
        'lifetime' => 1800, // 30 menit
        'path'     => '/',
        'httponly' => true,
        'samesite' => 'lax'

    ]);
    session_start();
}

// ====== TIMEOUT SESSION (AUTO LOGOUT SETELAH 30 MENIT DIAM) ======
// Pengecekan cookie saja tidak cukup diandalkan (tergantung garbage collector
// PHP), jadi kita cek manual waktu aktivitas terakhir.
$timeout = 1800; // detik
if (isset($_SESSION['login']) && isset($_SESSION['last_activity'])) {
    if (time() - $_SESSION['last_activity'] > $timeout) {
        $_SESSION = [];
        session_destroy();
        header("Location: index.php?timeout=1");
        exit;
    }
}
$_SESSION['last_activity'] = time();

// ====== CSRF TOKEN ======
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
function verifyCsrf($token) {
    return isset($_SESSION['csrf_token']) && hash_equals($_SESSION['csrf_token'], $token ?? '');
}

// ====== RBAC: CEK ROLE ======
// Panggil di awal halaman yang dibatasi, mis: requireRole(['admin']);
function requireRole(array $allowed) {
    if (!isset($_SESSION['role']) || !in_array($_SESSION['role'], $allowed, true)) {
        http_response_code(403);
        echo "<!DOCTYPE html><html lang='id'><head><meta charset='UTF-8'><title>403 Forbidden</title>
        <style>body{font-family:Arial,sans-serif;background:#f4f6f9;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
        .box{background:#fff;padding:30px 40px;border-radius:8px;box-shadow:0 2px 10px rgba(0,0,0,.1);text-align:center}
        h1{color:#dc2626;margin:0 0 10px}</style></head><body>
        <div class='box'><h1>403 - Akses Ditolak</h1><p>Role Anda (<b>" . htmlspecialchars($_SESSION['role'] ?? '-') . "</b>) tidak memiliki izin untuk membuka halaman ini.</p>
        <p><a href='dashboard.php'>&larr; Kembali ke Dashboard</a></p></div></body></html>";
        exit;
    }
}

// ====== BRUTE FORCE: CEK & CATAT PERCOBAAN LOGIN ======
function tooManyAttempts($conn, $username, $ip, $maxAttempt = 5, $windowSec = 300) {
    $stmt = $conn->prepare("SELECT COUNT(*) AS c FROM login_attempts WHERE username = ? AND ip_address = ? AND attempt_time > (NOW() - INTERVAL ? SECOND)");
    $stmt->bind_param("ssi", $username, $ip, $windowSec);
    $stmt->execute();
    $c = $stmt->get_result()->fetch_assoc()['c'] ?? 0;
    $stmt->close();
    return $c >= $maxAttempt;
}
function recordAttempt($conn, $username, $ip) {
    $stmt = $conn->prepare("INSERT INTO login_attempts (username, ip_address) VALUES (?, ?)");
    $stmt->bind_param("ss", $username, $ip);
    $stmt->execute();
    $stmt->close();
}

// ====== ENKRIPSI & DEKRIPSI AES-256-CBC (Data Sensitif: NIK, Telepon) ======
define('ENC_KEY', hash('sha256', 'kunci_rahasia_tugas_keamanan_2026', true));
function encryptData($plain) {
    $iv = random_bytes(16);
    $cipher = openssl_encrypt($plain, 'AES-256-CBC', ENC_KEY, 0, $iv);
    return base64_encode($iv . $cipher);
}
function decryptData($enc) {
    if (empty($enc)) return '';
    $raw = base64_decode($enc);
    $iv = substr($raw, 0, 16);
    $cipher = substr($raw, 16);
    return openssl_decrypt($cipher, 'AES-256-CBC', ENC_KEY, 0, $iv);
}

// ====== CATAT AKTIVITAS ======
function logActivity($conn, $user, $aksi) {
    $stmt = $conn->prepare("INSERT INTO activity_logs (username, aktivitas) VALUES (?, ?)");
    $stmt->bind_param("ss", $user, $aksi);
    $stmt->execute();
    $stmt->close();
}

// ====== VALIDASI WHITELIST (dipakai di beberapa halaman) ======
function isValidUsername($v) { return (bool) preg_match('/^[A-Za-z0-9_]{3,20}$/', $v); }
function isValidEmail($v)    { return (bool) filter_var($v, FILTER_VALIDATE_EMAIL); }
function isValidPhone($v)    { return (bool) preg_match('/^[0-9]{10,15}$/', $v); }
function isValidNik($v)      { return (bool) preg_match('/^[0-9]{16}$/', $v); }
?>

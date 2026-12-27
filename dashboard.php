<?php
include 'db.php';

if (!isset($_SESSION['login'])) {
    header("Location: index.php");
    exit;
}

$page = isset($_GET['page']) ? $_GET['page'] : 'sqli';

// --- RBAC: halaman yang dibatasi perannya ---
// admin  : semua halaman
// dosen  : semua halaman kecuali manajemen akun (tidak ada di app ini, jadi full juga)
// mahasiswa : TIDAK BOLEH membuka "Activity Logs" (data aktivitas semua user)
if ($page === 'logs') {
    requireRole(['admin', 'dosen']); // mahasiswa yang mencoba ?page=logs akan dapat 403
}

if (!isset($_SESSION['security_level'])) $_SESSION['security_level'] = 'low';
if (isset($_POST['set_security'])) $_SESSION['security_level'] = $_POST['security_level'];
$level = $_SESSION['security_level'];

$msg = "";
$output = "";

// --- 1. SQL INJECTION (Regular) ---
if ($page == 'sqli' && isset($_POST['submit_sqli'])) {
    $id = $_POST['user_id'];
    if ($level === 'low') {
        $q = "SELECT id, username, role FROM users WHERE id = '$id'";
        $res = @mysqli_query($conn, $q);
        $output = "<strong>Query:</strong> <code>" . htmlspecialchars($q) . "</code><br><br>";
        if ($res && mysqli_num_rows($res) > 0) {
            while ($r = mysqli_fetch_assoc($res)) {
                $output .= "ID: {$r['id']} | Username: {$r['username']} | Role: {$r['role']}<br>";
            }
        } else {
            $output .= "Data tidak ditemukan.";
        }
    } elseif (!ctype_digit($id)) {
        $output = "input ditolak! user id hanya boleh berupa angka.";

    } else {
        $stmt = $conn->prepare("SELECT id, username, role FROM users WHERE id = ?");
        $stmt->bind_param("i", $id);
        $stmt->execute();
        $res = $stmt->get_result();
        if ($res->num_rows > 0) {
            $r = $res->fetch_assoc();
            $output = "ID: {$r['id']} | Username: " . htmlspecialchars($r['username']) . " | Role: {$r['role']}";
        } else {
            $output = "Data tidak ditemukan (Prepared Statement aktif).";
        }
        $stmt->close();
    }
}

// --- 2. SQL INJECTION (Blind / Boolean-based) ---
if ($page == 'sqli_blind' && isset($_POST['submit_blind'])) {
    $id = $_POST['user_id'];
    if ($level === 'low') {
        $q = "SELECT id FROM users WHERE id = '$id'";
        $res = @mysqli_query($conn, $q);
        $output = ($res && mysqli_num_rows($res) > 0)
            ? "<span style='color:green'>User ID exists in the database.</span>"
            : "<span style='color:red'>User ID is MISSING from the database.</span>";
    } elseif (!ctype_digit($id)) {
       $output = "<span style='color:red'>input ditolak! user ID hanya boleh berupa angka.</span>";    
    } else {
        $stmt = $conn->prepare("SELECT id FROM users WHERE id = ?");
        $stmt->bind_param("i", $id);
        $stmt->execute();
        $res = $stmt->get_result();
        $output = ($res->num_rows > 0)
            ? "<span style='color:green'>User ID exists in the database.</span>"
            : "<span style='color:red'>User ID is MISSING from the database.</span>";
        $stmt->close();
    }
}

// --- 3. STORED XSS & FILE UPLOAD ---
if ($page == 'catatan' && isset($_POST['simpan'])) {
    if ($level === 'high' && !verifyCsrf($_POST['csrf_token'] ?? '')) {
        $msg = "<p class='msg error'>[CSRF] Token tidak valid! Permintaan ditolak.</p>";
    } else {
        $judul = trim($_POST['judul']);
        $isi   = trim($_POST['isi']);
        $foto_name = null;

        if (!empty($_FILES['foto']['name'])) {
            $file = $_FILES['foto'];
            $ext = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
            if ($level === 'low') {
                // RENTAN: tidak ada validasi ekstensi/isi file sama sekali
                $foto_name = basename($file['name']);
                move_uploaded_file($file['tmp_name'], __DIR__ . "/uploads/" . $foto_name);
            } else {
                $allowed = ['jpg', 'jpeg', 'png'];
                $mime = mime_content_type($file['tmp_name']);
                if (in_array($ext, $allowed) && in_array($mime, ['image/jpeg', 'image/png']) && $file['size'] <= 2000000) {
                    $foto_name = bin2hex(random_bytes(8)) . "." . $ext;
                    move_uploaded_file($file['tmp_name'], __DIR__ . "/uploads/" . $foto_name);
                } else {
                    $msg = "<p class='msg error'>Upload ditolak! Hanya JPEG/PNG maks 2MB.</p>";
                }
            }
        }

        if (empty($msg)) {
            $stmt = $conn->prepare("INSERT INTO catatan (judul, isi, foto) VALUES (?, ?, ?)");
            $stmt->bind_param("sss", $judul, $isi, $foto_name);
            $stmt->execute();
            $stmt->close();
            $msg = "<p class='msg success'>Data berhasil disimpan!</p>";
            logActivity($conn, $_SESSION['username'], "Menambah catatan: $judul");
        }
    }
}

// --- 4. COMMAND INJECTION (cross-platform: Windows & Linux) ---
if ($page == 'cmd' && isset($_POST['ping'])) {
    $ip = $_POST['ip'];
    $flag = (stripos(PHP_OS, 'WIN') === 0) ? '-n' : '-c';
    if ($level === 'low') {
        // RENTAN: input digabung langsung ke perintah shell
        $output = "<pre>" . shell_exec("ping $flag 2 " . $ip) . "</pre>";
    } else {
        if (filter_var($ip, FILTER_VALIDATE_IP)) {
            $output = "<pre>" . shell_exec("ping $flag 2 " . escapeshellarg($ip)) . "</pre>";
        } else {
            $output = "<p class='msg error'>Input ditolak! Hanya alamat IP valid yang diizinkan.</p>";
        }
    }
}

// --- 5. ENKRIPSI DATA SENSITIF (AES-256) & VALIDASI WHITELIST ---
if ($page == 'kripto' && isset($_POST['simpan_nik'])) {
    $nik  = trim($_POST['nik']);
    $telp = trim($_POST['telp']);
    if (!isValidNik($nik)) {
        $msg = "<p class='msg error'>Validasi Whitelist Gagal: NIK harus tepat 16 digit angka!</p>";
    } elseif ($telp !== '' && !isValidPhone($telp)) {
        $msg = "<p class='msg error'>Validasi Whitelist Gagal: Nomor telepon harus 10-15 digit angka!</p>";
    } else {
        $encNik  = encryptData($nik);
        $encTelp = $telp !== '' ? encryptData($telp) : null;
        $u = $_SESSION['username'];
        $stmt = $conn->prepare("UPDATE users SET nik_enc = ?, telp_enc = ? WHERE username = ?");
        $stmt->bind_param("sss", $encNik, $encTelp, $u);
        $stmt->execute();
        $stmt->close();
        $msg = "<p class='msg success'>Data berhasil dienkripsi (AES-256-CBC) dan disimpan ke database!</p>";
    }
}

// --- 6. GANTI PASSWORD (demo CSRF seperti DVWA) ---
if ($page == 'ganti_password' && isset($_POST['ganti'])) {
    if ($level === 'high' && !verifyCsrf($_POST['csrf_token'] ?? '')) {
        $msg = "<p class='msg error'>[CSRF] Token tidak valid! Permintaan ditolak.</p>";
    } else {
        $pwBaru = $_POST['password_baru'];
        $konfirmasi = $_POST['konfirmasi'];
        if (strlen($pwBaru) < 6) {
            $msg = "<p class='msg error'>Password minimal 6 karakter.</p>";
        } elseif ($pwBaru !== $konfirmasi) {
            $msg = "<p class='msg error'>Konfirmasi password tidak sama!</p>";
        } else {
            $hash = password_hash($pwBaru, PASSWORD_BCRYPT, ['cost' => 12]);
            $u = $_SESSION['username'];
            $stmt = $conn->prepare("UPDATE users SET password = ? WHERE username = ?");
            $stmt->bind_param("ss", $hash, $u);
            $stmt->execute();
            $stmt->close();
            $msg = "<p class='msg success'>Password berhasil diganti.</p>";
            logActivity($conn, $u, "Mengganti password (level=$level)");
        }
    }
}

$data_catatan = mysqli_query($conn, "SELECT * FROM catatan ORDER BY id DESC");

// Diperbaiki: dulu string digabung langsung (rawan SQLi juga di halaman ini walau
// username berasal dari session, bukan input pengguna langsung) -> sekarang prepared statement.
$stmt = $conn->prepare("SELECT * FROM users WHERE username = ?");
$stmt->bind_param("s", $_SESSION['username']);
$stmt->execute();
$user_row = $stmt->get_result()->fetch_assoc();
$stmt->close();

$logs = mysqli_query($conn, "SELECT * FROM activity_logs ORDER BY id DESC LIMIT 10");
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <title>Security Lab - Tugas Keamanan Web</title>
    <style>
        * { box-sizing: border-box; }
        body { font-family: Arial, sans-serif; background: #f4f6f9; margin: 0; display: flex; min-height: 100vh; }
        .sidebar { width: 250px; background: #1e293b; color: white; padding: 20px; display: flex; flex-direction: column; }
        .sidebar h2 { font-size: 17px; margin: 0 0 10px; border-bottom: 1px solid #334155; padding-bottom: 10px; }
        .sidebar a { display: block; color: #cbd5e1; text-decoration: none; padding: 8px 12px; margin: 2px 0; border-radius: 4px; font-size: 13px; }
        .sidebar a:hover, .sidebar a.active { background: #2563eb; color: white; }
        .sidebar a.logout { margin-top: auto; background: #dc2626; text-align: center; color: white; }
        .role-badge { display:inline-block; padding:2px 8px; border-radius:4px; font-size:11px; background:#475569; margin-top:4px; }
        .security-box { background: #334155; padding: 10px; border-radius: 6px; margin: 15px 0; font-size: 12px; }
        .security-box select, .security-box button { width: 100%; padding: 6px; margin-top: 6px; border-radius: 4px; border: none; }
        .security-box button { background: #16a34a; color: white; cursor: pointer; }
        .content { flex: 1; padding: 25px; }
        .card { max-width: 780px; background: white; padding: 25px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.08); }
        input, textarea { width: 100%; padding: 9px; margin: 6px 0 12px; border: 1px solid #cbd5e1; border-radius: 4px; }
        button.btn { padding: 9px 18px; background: #2563eb; color: white; border: none; border-radius: 4px; cursor: pointer; }
        .msg { padding: 10px; border-radius: 4px; font-size: 13px; }
        .msg.success { background: #dcfce7; color: #166534; }
        .msg.error { background: #fee2e2; color: #991b1b; }
        .badge { padding: 2px 7px; font-size: 11px; border-radius: 4px; color: white; }
        .badge.low { background: #dc2626; }
        .badge.high { background: #16a34a; }
        pre { background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; }
    </style>
</head>
<body>
    <div class="sidebar">
        <h2>DVWA Security Lab</h2>
        <p style="font-size:12px; color:#94a3b8; margin-bottom:0;">User: <?= htmlspecialchars($_SESSION['username']) ?></p>
        <span class="role-badge"><?= htmlspecialchars(strtoupper($_SESSION['role'] ?? '-')) ?></span>

        <a href="?page=sqli" class="<?= $page=='sqli'?'active':'' ?>">SQL Injection</a>
        <a href="?page=sqli_blind" class="<?= $page=='sqli_blind'?'active':'' ?>">SQL Injection (Blind)</a>
        <a href="?page=xss_ref" class="<?= $page=='xss_ref'?'active':'' ?>">XSS (Reflected)</a>
        <a href="?page=catatan" class="<?= $page=='catatan'?'active':'' ?>">Stored XSS & File Upload</a>
        <a href="?page=lfi" class="<?= $page=='lfi'?'active':'' ?>">File Inclusion (LFI)</a>
        <a href="?page=cmd" class="<?= $page=='cmd'?'active':'' ?>">Command Injection</a>
        <a href="?page=kripto" class="<?= $page=='kripto'?'active':'' ?>">Enkripsi AES-256 & Validasi</a>
        <a href="?page=ganti_password" class="<?= $page=='ganti_password'?'active':'' ?>">Ganti Password (CSRF)</a>
        <a href="?page=logs" class="<?= $page=='logs'?'active':'' ?>">Activity Logs (admin/dosen)</a>

        <div class="security-box">
            <strong>Security Level:</strong> <span class="badge <?= $level ?>"><?= strtoupper($level) ?></span>
            <form method="POST">
                <select name="security_level">
                    <option value="low" <?= $level=='low'?'selected':'' ?>>Low (Rentan)</option>
                    <option value="high" <?= $level=='high'?'selected':'' ?>>High (Aman)</option>
                </select>
                <button type="submit" name="set_security">Submit</button>
            </form>
        </div>

        <a href="logout.php" class="logout">Logout</a>
    </div>

    <div class="content">
        <div class="card">
            <?= $msg ?>

            <?php if ($page == 'sqli'): ?>
                <h2>SQL Injection</h2>
                <form method="POST">
                    <label>User ID:</label>
                    <input type="text" name="user_id" required>
                    <button type="submit" name="submit_sqli" class="btn">Submit</button>
                </form>
                <?php if ($output) echo "<div class='msg' style='background:#f1f5f9;margin-top:15px;'>$output</div>"; ?>

            <?php elseif ($page == 'sqli_blind'): ?>
                <h2>SQL Injection (Blind / Boolean-based)</h2>
                <p style="font-size:13px;">Coba payload: <code>1' AND 1=1 #</code> vs <code>1' AND 1=2 #</code></p>
                <form method="POST">
                    <label>User ID:</label>
                    <input type="text" name="user_id" required>
                    <button type="submit" name="submit_blind" class="btn">Submit</button>
                </form>
                <?php if ($output) echo "<div class='msg' style='background:#f1f5f9;margin-top:15px;'>$output</div>"; ?>

            <?php elseif ($page == 'xss_ref'): ?>
                <h2>XSS (Reflected)</h2>
                <p style="font-size:13px;">Coba payload: <code>&lt;script&gt;alert('XSS')&lt;/script&gt;</code></p>
                <form method="GET">
                    <input type="hidden" name="page" value="xss_ref">
                    <label>What's your name?</label>
                    <input type="text" name="name">
                    <button type="submit" class="btn">Submit</button>
                </form>
                <?php if (isset($_GET['name'])): ?>
                    <div class="msg" style="background:#f1f5f9;margin-top:15px;">
                        Hello <?= $level==='low' ? $_GET['name'] : htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8') ?>
                    </div>
                <?php endif; ?>

            <?php elseif ($page == 'catatan'): ?>
                <h2>Stored XSS, File Upload & CSRF Protection</h2>
                <form method="POST" enctype="multipart/form-data">
                    <input type="hidden" name="csrf_token" value="<?= $_SESSION['csrf_token'] ?>">
                    <label>Judul</label>
                    <input type="text" name="judul" required>
                    <label>Isi Catatan (Coba Stored XSS)</label>
                    <textarea name="isi" rows="3" required></textarea>
                    <label>Upload Foto (Coba upload .jpg vs .php)</label>
                    <input type="file" name="foto">
                    <button type="submit" name="simpan" class="btn">Simpan</button>
                </form>
                <hr>
                <?php while ($r = mysqli_fetch_assoc($data_catatan)): ?>
                    <div style="border-bottom:1px solid #eee;padding:8px 0;">
                        <strong><?= $level==='low' ? $r['judul'] : htmlspecialchars($r['judul']) ?></strong>
                        <p><?= $level==='low' ? $r['isi'] : htmlspecialchars($r['isi']) ?></p>
                        <?php if ($r['foto']): ?>
                            <small>File: <?= htmlspecialchars($r['foto']) ?></small>
                        <?php endif; ?>
                    </div>
                <?php endwhile; ?>

            <?php elseif ($page == 'lfi'): ?>
                <h2>File Inclusion (LFI)</h2>
                <p style="font-size:13px;">Ubah parameter <code>?page=lfi&file=</code> di URL. Mode High hanya mengizinkan file whitelist.</p>
                <p>Contoh link: <a href="?page=lfi&file=info.txt">?file=info.txt</a></p>
                <?php
                $f = $_GET['file'] ?? '';
                if ($f) {
                    if ($level === 'low') {
                        echo "<pre>" . htmlspecialchars(@file_get_contents($f) ?: "File tidak ditemukan.") . "</pre>";
                    } else {
                        echo ($f === 'info.txt') ? "<pre>" . htmlspecialchars(@file_get_contents(__DIR__ . '/info.txt')) . "</pre>" : "<p class='msg error'>Akses ditolak! File tidak ada dalam whitelist.</p>";
                    }
                }
                ?>

            <?php elseif ($page == 'cmd'): ?>
                <h2>Command Injection</h2>
                <p style="font-size:13px;">Coba input normal: <code>127.0.0.1</code> atau payload: <code>127.0.0.1 &amp; whoami</code> (Linux) / <code>127.0.0.1 &amp; whoami</code> (Windows)</p>
                <form method="POST">
                    <label>Enter an IP address:</label>
                    <input type="text" name="ip" value="127.0.0.1" required>
                    <button type="submit" name="ping" class="btn">Submit</button>
                </form>
                <?= $output ?>

            <?php elseif ($page == 'kripto'): ?>
                <h2>Enkripsi AES-256-CBC & Validasi Whitelist</h2>
                <form method="POST">
                    <label>NIK (Wajib 16 digit angka - Whitelist Regex):</label>
                    <input type="text" name="nik" placeholder="3274012345678901" required>
                    <label>No. Telepon (10-15 digit, opsional):</label>
                    <input type="text" name="telp" placeholder="081234567890">
                    <button type="submit" name="simpan_nik" class="btn">Enkripsi & Simpan</button>
                </form>
                <?php if (!empty($user_row['nik_enc'])): ?>
                    <hr>
                    <p><strong>NIK tersimpan di DB (Ciphertext):</strong><br><code><?= htmlspecialchars($user_row['nik_enc']) ?></code></p>
                    <p><strong>Hasil Dekripsi NIK:</strong> <code><?= htmlspecialchars(decryptData($user_row['nik_enc'])) ?></code></p>
                <?php endif; ?>
                <?php if (!empty($user_row['telp_enc'])): ?>
                    <p><strong>Telepon tersimpan di DB (Ciphertext):</strong><br><code><?= htmlspecialchars($user_row['telp_enc']) ?></code></p>
                    <p><strong>Hasil Dekripsi Telepon:</strong> <code><?= htmlspecialchars(decryptData($user_row['telp_enc'])) ?></code></p>
                <?php endif; ?>

            <?php elseif ($page == 'ganti_password'): ?>
                <h2>Ganti Password (Demo CSRF)</h2>
                <p style="font-size:13px;">Mode Low = tanpa token CSRF (rentan, coba file <code>csrf_attack.html</code> di folder <code>bukti_serangan</code>). Mode High = dengan token CSRF.</p>
                <form method="POST">
                    <?php if ($level === 'high'): ?>
                    <input type="hidden" name="csrf_token" value="<?= $_SESSION['csrf_token'] ?>">
                    <?php endif; ?>
                    <label>Password Baru</label>
                    <input type="password" name="password_baru" required minlength="6">
                    <label>Konfirmasi Password</label>
                    <input type="password" name="konfirmasi" required minlength="6">
                    <button type="submit" name="ganti" class="btn">Ganti Password</button>
                </form>

            <?php elseif ($page == 'logs'): ?>
                <h2>Activity Logs</h2>
                <p style="font-size:13px;color:#64748b;">Halaman ini dibatasi RBAC: hanya role <b>admin</b> dan <b>dosen</b>. Login sebagai mahasiswa lalu buka <code>?page=logs</code> langsung dari URL untuk melihat halaman 403.</p>
                <?php while ($l = mysqli_fetch_assoc($logs)): ?>
                    <p style="font-size:13px;border-bottom:1px solid #eee;padding:4px 0;">
                        <strong><?= htmlspecialchars($l['username']) ?></strong> — <?= htmlspecialchars($l['aktivitas']) ?> <small style="color:#64748b">(<?= $l['waktu'] ?>)</small>
                    </p>
                <?php endwhile; ?>
            <?php endif; ?>
        </div>
    </div>
</body>
</html>

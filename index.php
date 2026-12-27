<?php
// db.php sudah menangani session_start() dengan konfigurasi cookie aman.
// JANGAN panggil session_start() lagi di sini - itu sebabnya versi
// sebelumnya proteksi cookie (HttpOnly/SameSite/timeout) tidak pernah aktif.
include 'db.php';

$error = "";
$info  = "";

if (isset($_GET['timeout'])) {
    $info = "Sesi Anda berakhir karena 30 menit tidak aktif. Silakan login kembali.";
}
if (isset($_GET['registered'])) {
    $info = "Registrasi berhasil! Silakan login.";
}

if (isset($_POST['login'])) {
    $username = $_POST['username'];
    $password = $_POST['password'];
    $ip = $_SERVER['REMOTE_ADDR'];

    // --- PROTEKSI BRUTE FORCE (5x gagal / 5 menit per user+IP) ---
    if (tooManyAttempts($conn, $username, $ip)) {
        $error = "Terlalu banyak percobaan login gagal. Coba lagi dalam beberapa menit.";
    } else {
        // --- VERSI AMAN (Prepared Statement & Verifikasi Hash Bcrypt) ---
        $stmt = $conn->prepare("SELECT id, username, password, role FROM users WHERE username = ?");
        $stmt->bind_param("s", $username);
        $stmt->execute();
        $result = $stmt->get_result();

        $loginOk = false;
        if ($result->num_rows > 0) {
            $row = $result->fetch_assoc();
            if (password_verify($password, $row['password'])) {
                $loginOk = true;
            }
        }
        $stmt->close();

        /* --- VERSI RENTAN (untuk simulasi SQL Injection seperti DVWA Low) ---
           Non-aktifkan blok di atas & aktifkan ini untuk pengujian, lalu
           kembalikan seperti semula setelah selesai:

           $query = "SELECT * FROM users WHERE username = '$username' AND password = '$password'";
           $result = mysqli_query($conn, $query);
           if (mysqli_num_rows($result) > 0) {
               $row = mysqli_fetch_assoc($result);
               $loginOk = true;
           }
        */

        if ($loginOk) {
            // Cegah Session Fixation: buat ID session baru setelah login
            session_regenerate_id(true);
            $_SESSION['login'] = true;
            $_SESSION['username'] = $row['username'];
            $_SESSION['role'] = $row['role'];
            $_SESSION['last_activity'] = time();
            logActivity($conn, $row['username'], "Login berhasil");
            header("Location: dashboard.php");
            exit;
        } else {
            recordAttempt($conn, $username, $ip);
            $error = "Username atau password salah!";
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <title>Login - Security Lab Tugas Keamanan Web</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f4f6f9; display: flex; justify-content: center; align-items: center; height: 100vh; margin:0; }
        .card { background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); width: 320px; }
        input { width: 100%; padding: 10px; margin: 8px 0; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
        button { width: 100%; padding: 10px; background: #007bff; color: white; border: none; border-radius: 4px; cursor: pointer; }
        .error { color: #991b1b; background:#fee2e2; padding:8px; border-radius:4px; font-size: 13px; }
        .info  { color: #166534; background:#dcfce7; padding:8px; border-radius:4px; font-size: 13px; }
        .foot { text-align:center; margin-top:14px; font-size:13px; }
        .foot a { color:#2563eb; text-decoration:none; }
        .demo { font-size:11px; color:#94a3b8; margin-top:16px; line-height:1.5; }
    </style>
</head>
<body>
    <div class="card">
        <h2>Login Aplikasi</h2>
        <?php if ($error) echo "<p class='error'>$error</p>"; ?>
        <?php if ($info)  echo "<p class='info'>$info</p>"; ?>
        <form method="POST">
            <label>Username</label>
            <input type="text" name="username" required placeholder="admin">
            <label>Password</label>
            <input type="password" name="password" required placeholder="admin123">
            <button type="submit" name="login">Masuk</button>
        </form>
        <p class="foot">Belum punya akun? <a href="register.php">Daftar</a></p>
        <p class="demo">
            Akun demo (lihat database.sql):<br>
            admin / admin123 (role: admin)<br>
            dosen_taufik / dosen123 (role: dosen)<br>
            mhs_budi / mhs123 (role: mahasiswa)
        </p>
    </div>
</body>
</html>

<?php
include 'db.php';
$error = "";

if (isset($_POST['daftar'])) {
    $username = trim($_POST['username'] ?? '');
    $email    = trim($_POST['email'] ?? '');
    $password = $_POST['password'] ?? '';

    // --- VALIDASI WHITELIST (SERVER-SIDE, wajib meski sudah ada client-side) ---
    if (!isValidUsername($username)) {
        $error = "Username tidak valid! Hanya huruf, angka, underscore (3-20 karakter).";
    } elseif (!isValidEmail($email)) {
        $error = "Format email tidak valid!";
    } elseif (strlen($password) < 6) {
        $error = "Password minimal 6 karakter.";
    } else {
        $stmt = $conn->prepare("SELECT id FROM users WHERE username = ?");
        $stmt->bind_param("s", $username);
        $stmt->execute();
        if ($stmt->get_result()->num_rows > 0) {
            $error = "Username sudah dipakai!";
        } else {
            $stmt->close();
            // --- HASHING PASSWORD DENGAN BCRYPT (satu arah, tidak bisa dibalik) ---
            $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
            $role = 'mahasiswa'; // default role untuk pendaftar baru (RBAC)
            $stmt = $conn->prepare("INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, ?)");
            $stmt->bind_param("ssss", $username, $email, $hash, $role);
            $stmt->execute();
            $stmt->close();
            header("Location: index.php?registered=1");
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <title>Registrasi - Security Lab</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f4f6f9; display: flex; justify-content: center; align-items: center; height: 100vh; margin:0; }
        .card { background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); width: 340px; }
        input { width: 100%; padding: 10px; margin: 8px 0; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
        button { width: 100%; padding: 10px; background: #16a34a; color: white; border: none; border-radius: 4px; cursor: pointer; }
        .error { color: #991b1b; background:#fee2e2; padding:8px; border-radius:4px; font-size: 13px; }
        .foot { text-align:center; margin-top:14px; font-size:13px; }
        .foot a { color:#2563eb; text-decoration:none; }
        small { color:#64748b; }
    </style>
</head>
<body>
    <div class="card">
        <h2>Daftar Akun</h2>
        <?php if ($error) echo "<p class='error'>$error</p>"; ?>
        <form method="POST" onsubmit="return validasi();">
            <label>Username</label>
            <input type="text" id="username" name="username" pattern="[A-Za-z0-9_]{3,20}" title="Huruf, angka, underscore, 3-20 karakter" required>
            <small>Hanya huruf, angka, underscore (3-20 karakter)</small>
            <label>Email</label>
            <input type="email" id="email" name="email" required>
            <label>Password</label>
            <input type="password" id="password" name="password" minlength="6" required>
            <small>Akan disimpan sebagai hash bcrypt, bukan teks asli</small>
            <button type="submit" name="daftar">Daftar</button>
        </form>
        <p class="foot"><a href="index.php">&larr; Kembali ke Login</a></p>
    </div>
    <script>
    // --- VALIDASI CLIENT-SIDE (cepat, UX; TETAP WAJIB divalidasi ulang di server) ---
    function validasi() {
        const u = document.getElementById('username').value;
        if (!/^[A-Za-z0-9_]{3,20}$/.test(u)) {
            alert('Username tidak valid!');
            return false;
        }
        return true;
    }
    </script>
</body>
</html>

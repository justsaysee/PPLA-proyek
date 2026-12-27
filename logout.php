<?php
include 'db.php';
if (isset($_SESSION['username'])) {
    logActivity($conn, $_SESSION['username'], "Logout");
}
$_SESSION = [];
session_destroy();
header("Location: index.php");
exit;
?>

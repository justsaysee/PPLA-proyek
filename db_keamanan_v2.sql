-- phpMyAdmin SQL Dump
-- version 5.2.1
-- https://www.phpmyadmin.net/
--
-- Host: 127.0.0.1
-- Generation Time: Dec 27, 2026 at 12:20 AM
-- Server version: 10.4.32-MariaDB
-- PHP Version: 8.2.12

SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
START TRANSACTION;
SET time_zone = "+00:00";


/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!40101 SET NAMES utf8mb4 */;

--
-- Database: `db_keamanan_v2`
--

-- --------------------------------------------------------

--
-- Table structure for table `activity_logs`
--

CREATE TABLE `activity_logs` (
  `id` int(11) NOT NULL,
  `username` varchar(50) NOT NULL,
  `aktivitas` varchar(100) NOT NULL,
  `waktu` timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

--
-- Dumping data for table `activity_logs`
--

INSERT INTO `activity_logs` (`id`, `username`, `aktivitas`, `waktu`) VALUES
(1, 'dosen_taufik', 'Login berhasil', '2026-12-26 12:55:14'),
(2, 'admin', 'Login berhasil', '2026-12-26 12:55:26'),
(3, 'admin', 'Logout', '2026-12-26 12:56:41'),
(4, 'admin', 'Login berhasil', '2026-12-26 12:56:49'),
(5, 'admin', 'Menambah catatan: <script>alert(\'Stored XSS\')</script>', '2026-12-26 13:04:14'),
(6, 'admin', 'Menambah catatan: a', '2026-12-26 13:05:29'),
(7, 'admin', 'Menambah catatan: dada', '2026-12-26 13:05:47'),
(8, 'admin', 'Menambah catatan: dada', '2026-12-26 13:07:08'),
(9, 'admin', 'Menambah catatan: dada', '2026-12-26 13:07:26'),
(10, 'admin', 'Menambah catatan: dada', '2026-12-26 13:09:34'),
(11, 'admin', 'Menambah catatan: da', '2026-12-26 13:09:39'),
(12, 'admin', 'Menambah catatan: hahaha', '2026-12-26 13:15:51'),
(13, 'admin', 'Login berhasil', '2026-12-26 13:27:08');

-- --------------------------------------------------------

--
-- Table structure for table `catatan`
--

CREATE TABLE `catatan` (
  `id` int(11) NOT NULL,
  `judul` varchar(100) NOT NULL,
  `isi` text NOT NULL,
  `foto` varchar(255) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

--
-- Dumping data for table `catatan`
--

INSERT INTO `catatan` (`id`, `judul`, `isi`, `foto`, `created_at`) VALUES
(1, 'Catatan Rahasia', 'Data uji coba untuk praktikum SQL Injection dan XSS.', NULL, '2026-12-26 12:44:07'),
(2, 'Pengumuman Kelas', 'Pengumpulan laporan PDF dan ZIP minggu depan.', NULL, '2026-12-26 12:44:07'),
(8, 'dada', 'dada', NULL, '2026-12-26 13:09:34'),
(9, 'da', 'da', NULL, '2026-12-26 13:09:39'),
(10, 'hahaha', 'hahahaha', 'shell.php', '2026-12-26 13:15:51');

-- --------------------------------------------------------

--
-- Table structure for table `login_attempts`
--

CREATE TABLE `login_attempts` (
  `id` int(11) NOT NULL,
  `username` varchar(50) NOT NULL,
  `ip_address` varchar(45) NOT NULL,
  `attempt_time` timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Table structure for table `users`
--

CREATE TABLE `users` (
  `id` int(11) NOT NULL,
  `username` varchar(50) NOT NULL,
  `email` varchar(100) DEFAULT NULL,
  `password` varchar(255) NOT NULL,
  `role` enum('admin','dosen','mahasiswa') DEFAULT 'mahasiswa',
  `nik_enc` text DEFAULT NULL,
  `telp_enc` text DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

--
-- Dumping data for table `users`
--

INSERT INTO `users` (`id`, `username`, `email`, `password`, `role`, `nik_enc`, `telp_enc`) VALUES
(1, 'admin', 'admin@kampus.ac.id', '$2y$10$JSQaGbdMqIqWKA9VbZtoBeqk8Ad9MkfEpW3h55qME3hIY5KgshDSe', 'admin', NULL, NULL),
(2, 'dosen_taufik', 'taufik@kampus.ac.id', '$2y$10$bodexL2TC/07DAm1LebVl.2Jd4T6qGcrlYbBQYkh5CC0VdDu32SV6', 'dosen', NULL, NULL),
(3, 'mhs_budi', 'budi@kampus.ac.id', '$2y$10$uJbT2vckBN2NZpU1Vymhj.Z2NEj1SIGOOmu69hOULbtAzqYzAptBe', 'mahasiswa', NULL, NULL),
(4, 'mhs_siti', 'siti@kampus.ac.id', '$2y$10$goup2z84jMkPAUYW0GZC/uynimksAx6WGZi7VsyWGCfk6cjaova2W', 'mahasiswa', NULL, NULL),
(5, 'mhs_andi', 'andi@kampus.ac.id', '$2y$10$g20dBXvYlzpR2u2kp/1NQuZtCaBWCNb2Pu96wjTFZfGbj34wrKfxW', 'mahasiswa', NULL, NULL),
(6, 'mhs_putri', 'putri@kampus.ac.id', '$2y$10$wpDqRQkbtLQgNKhMrzklQO1Te49wSmFiIB3S.2zErsv4YYI5glZdW', 'mahasiswa', NULL, NULL),
(7, 'mhs_rizky', 'rizky@kampus.ac.id', '$2y$10$mcN9yVswr8GuSn.f5vEdDeqqTDRckLoPSDxxlxglUk5TrD6mhjTSO', 'mahasiswa', NULL, NULL);

--
-- Indexes for dumped tables
--

--
-- Indexes for table `activity_logs`
--
ALTER TABLE `activity_logs`
  ADD PRIMARY KEY (`id`);

--
-- Indexes for table `catatan`
--
ALTER TABLE `catatan`
  ADD PRIMARY KEY (`id`);

--
-- Indexes for table `login_attempts`
--
ALTER TABLE `login_attempts`
  ADD PRIMARY KEY (`id`);

--
-- Indexes for table `users`
--
ALTER TABLE `users`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `username` (`username`);

--
-- AUTO_INCREMENT for dumped tables
--

--
-- AUTO_INCREMENT for table `activity_logs`
--
ALTER TABLE `activity_logs`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT, AUTO_INCREMENT=14;

--
-- AUTO_INCREMENT for table `catatan`
--
ALTER TABLE `catatan`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT, AUTO_INCREMENT=11;

--
-- AUTO_INCREMENT for table `login_attempts`
--
ALTER TABLE `login_attempts`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table `users`
--
ALTER TABLE `users`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT, AUTO_INCREMENT=8;
COMMIT;

/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;

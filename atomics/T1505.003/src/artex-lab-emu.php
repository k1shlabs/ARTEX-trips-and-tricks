<?php
// ARTEX Defense Kit - lab emulation page (not a web shell).
// Runs a FIXED list of discovery commands so the web server spawns a shell,
// which is the telemetry ARTEX web shells leave (apache2 -> sh -> command).
// It reads no request input and answers only the allowed lab address.
// Install and remove it with Invoke-AtomicTest T1505.003 (test 1 and -Cleanup).
$allowed = 'ARTEX_LAB_ALLOWED_IP';
if ($_SERVER['REMOTE_ADDR'] !== $allowed) {
    http_response_code(403);
    exit;
}
header('Content-Type: text/plain');
foreach (['id', 'whoami', 'uname -a', 'hostname', 'cat /etc/os-release', 'ls -la /var/www'] as $cmd) {
    echo "### " . $cmd . "\n" . shell_exec($cmd) . "\n";
}

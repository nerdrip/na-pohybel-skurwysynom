<?php
declare(strict_types=1);

// Intended for "plesk bin extension --exec nps nps-health.php" only.
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit;
}
pm_Context::init('nps');
require_once __DIR__ . '/../library/Summary.php';

try {
    $ext = pm_Extension::getById('nps');
    $snapshot = Modules_Nps_Summary::read(time());
    $release = $ext->getRelease();
    if (!preg_match('/^[1-9][0-9]{0,8}$/D', $release) || pm_Settings::get('schema') !== '1') {
        exit(1);
    }
    echo json_encode([
        'id' => 'nps', 'version' => $ext->getVersion(), 'release' => (int)$release,
        'active' => $ext->isActive(), 'settings' => ['schema' => 1],
        'projection' => $snapshot['status'], 'v' => $snapshot['data']->v ?? 0,
        'plesk' => pm_ProductInfo::getVersion(),
        'php' => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '.' . PHP_RELEASE_VERSION,
    ], JSON_THROW_ON_ERROR), "\n";
} catch (Throwable $unavailable) {
    exit(1);
}

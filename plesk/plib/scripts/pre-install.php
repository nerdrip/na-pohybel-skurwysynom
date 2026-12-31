<?php
// Compatibility only. Installation is independent from agent availability.
pm_Context::init('nps');
if (PHP_OS_FAMILY !== 'Linux' || PHP_VERSION_ID < 80100
    || version_compare(pm_ProductInfo::getVersion(), '18.0.70', '<')
    || !function_exists('posix_getpwnam')) {
    fwrite(STDERR, "NPS requires Linux, Plesk 18.0.70+ and PHP 8.1+ with POSIX.\n");
    exit(1);
}

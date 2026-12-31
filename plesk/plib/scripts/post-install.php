<?php
pm_Context::init('nps');
$schema = pm_Settings::get('schema');
if ($schema === null || $schema === '0') {
    pm_Settings::set('schema', '1');
} elseif ($schema !== '1') {
    fwrite(STDERR, "Unknown NPS settings schema.\n");
    exit(1);
}

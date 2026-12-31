<?php
declare(strict_types=1);
require __DIR__ . '/plesk.fixture.php';

function check(bool $ok, string $what): void
{
    if (!$ok) {
        throw new RuntimeException("Failed: $what");
    }
}
set_error_handler(static function (int $number, string $message): bool {
    if (error_reporting() & $number) {
        throw new RuntimeException($message);
    }
    return true;
});
function verifySummary(array $row, string $expected, int $clock=1700000068): array
{
    $s = Modules_Nps_Summary::decode(json_encode($row, JSON_THROW_ON_ERROR), $clock);
    check($s['status'] === $expected, 'expected '.$expected.', got '.$s['status']);
    check(($s['data'] !== null) === ($expected === 'ok'), 'data exposed on failure');
    return $s;
}

$now = 1700000068;
$base = synthetic();
$s = verifySummary($base, 'ok');
verifySummary($base, 'ok', $now + 60);
verifySummary($base, 'ok', $now - 30);
verifySummary($base, 'future', $now - 31);
$stale = verifySummary($base,'stale',$now+61);
verifySummary(array_replace($base,['v'=>2]), 'incompatible');
verifySummary(array_replace($base,['secret'=>'must-not-leak']), 'invalid');
foreach (['sources','channels','tools','incidents'] as $name) {
    $changed = $base;
    $changed[$name][] = $base[$name][0];
    verifySummary($changed,'invalid');
    $changed[$name] = null;
    verifySummary($changed,'invalid');
    $changed[$name] = [['fake'=>'invalid']];
    verifySummary($changed,'invalid');
}
foreach (['bad/id','<script>','x?y',str_repeat('a',65),42,null] as $unsafe) {
    $changed = $base;
    $changed['incidents'][0]['id'] = $unsafe;
    verifySummary($changed,'invalid');
}
foreach (["new\nline", "text\u{202e}", str_repeat('a',257)] as $unsafe) {
    $changed = $base;
    $changed['incidents'][0]['events'][0]['detail'] = $unsafe;
    verifySummary($changed,'invalid');
}
$tooMany = $base;
for ($i=0; $i<257; $i++) {
    $tooMany['tools'][$i] = array_replace($base['tools'][0],['id'=>'item'.$i]);
}
verifySummary($tooMany,'invalid');
check(Modules_Nps_Summary::decode(str_repeat('x', 2097153),$now)['status'] === 'unsafe', 'size');
check(Modules_Nps_Summary::decode('{"v":1,',$now)['status'] === 'invalid', 'invalid JSON');
foreach (['pl','en'] as $lang) {
    $html = renderFixture($s, $lang);
    check(str_contains($html, $lang==='pl' ? 'Narzędzia' : 'Tools'), 'language');
    check(!str_contains($html,'<img') && str_contains($html,'&lt;img'), 'HTML escape');
    check(strpos($html,'T-2') < strpos($html,'T-1'), 'severity sort');
    check(substr_count($html,'<article ') === 196, 'registry count');
    check(str_contains($html, 'CORR-01') && str_contains($html,'T-1'), 'timeline');
    check(str_contains($html,'auditd') && str_contains($html,'syslog'), 'diagnostics');
    check(!str_contains($html,'<form') && !str_contains($html,'https://'), 'read only');
    check(preg_match('/data-report="([^"]+)"/', $html, $match) === 1,'report');
    $report = html_entity_decode($match[1], ENT_QUOTES | ENT_HTML5);
    $fields = json_decode($report, true, 10, JSON_THROW_ON_ERROR);
    check($fields['rule']==='CORR-01' && !str_contains($report,'onerror') && !str_contains($report,'T-2'), 'redaction');
    foreach ([$stale, Modules_Nps_Summary::failure('missing',$now), Modules_Nps_Summary::failure('denied',$now)] as $error) {
        $output = renderFixture($error,$lang);
        check(!str_contains($output,'T-1') && !str_contains($output,'nps-stats'), 'no data on error');
        check(str_contains($output,'npsctl doctor') && str_contains($output,'role="alert"'), 'instructions');
    }
}
echo "PASS v1 schema, size/time boundaries, invalid records, XSS, redaction, localization, diagnostics\n";

if (PHP_OS_FAMILY === 'Linux') {
    $root = sys_get_temp_dir().'/nps-panel-'.bin2hex(random_bytes(12));
    $dir = "$root/nps/plesk";
    mkdir($dir, 0700, true);
    $path = "$dir/summary.json";
    $uid = fileowner($dir);
    $load = new ReflectionMethod(Modules_Nps_Summary::class, 'load');
    $read = static fn()=> $load->invoke(null,$path,$uid,$now)['status'];
    check($read() === 'missing', 'missing');
    file_put_contents($path,json_encode($base));
    chmod($path,0640);
    check($read() === 'ok', 'trusted synthetic publisher');
    // For non-root fixtures the parent already fails the publisher check.
    check($load->invoke(null,$path,$uid+1,$now)['status'] === ($uid === 0 ? 'unsafe' : 'denied'),'wrong owner');
    chmod($path,0644);
    check($read() === 'unsafe','loose mode');
    chmod($path,0640);
    chmod($dir, 0777);
    check($read() === 'denied','loose parent');
    chmod($dir, 0700);
    link($path,"$dir/alias");
    check($read() === 'unsafe','hard link');
    unlink("$dir/alias");
    rename($path,"$dir/real");
    symlink("$dir/real",$path);
    check($read() === 'unsafe','symlink');
    unlink($path);
    if (function_exists('posix_mkfifo')) {
        posix_mkfifo($path,0600);
        check($read() === 'unsafe','FIFO');
        unlink($path);
    }
    unlink("$dir/real");
    rmdir($dir);
    rmdir("$root/nps");
    rmdir($root);
    echo "PASS Linux temporary directory, owner, modes, links and special files\n";
}
if (isset($argv[1])) {
    $snapshot = Modules_Nps_Summary::decode(file_get_contents($argv[1]),$now);
    check($snapshot['status']==='ok', 'Go demo projection '.$snapshot['status']);
    $html = renderFixture($snapshot,'pl');
    check(str_contains($html,'CORR-01') && str_contains($html,'AUTH-01'), 'Go escalation');
    check(count($snapshot['data']->tools)===196, 'Go registry');
    echo "PASS Go demo projection in PHP view\n";
}

<?php
declare(strict_types=1);
// Only the tests can substitute the snapshot and clock. This file is outside the ZIP.
require_once __DIR__ . '/../plesk/plib/library/Summary.php';

function synthetic(int $now = 1700000068): array
{
    $event = [
        'id'=>'E1', 'rule'=>'AUTH-01', 'at'=>$now-68, 'source'=>'journald',
        'kind'=>'auth.success', 'detail'=>'<img src=x onerror="alert(1)"> & SSH',
    ];
    $incident = [
        'id'=>'T-1','state'=>'acknowledged','severity'=>'high','rule'=>'AUTH-01',
        'first_at'=>$now-68, 'last_at'=>$now-68, 'revision'=>2,'count'=>1,'events'=>[$event],
    ];
    return [
        'v'=>1,'agent_version'=>'0.1.0','generated_at'=>$now,'hub'=>'unconfigured','updates'=>'manual',
        'sources'=>[['id'=>'auditd','status'=>'denied','last_success'=>0,'last_event'=>0,'dropped'=>4,'detail'=>'ACL']],
        'channels'=>[['id'=>'syslog','status'=>'pending','last_success'=>0,'pending'=>1]],
        'incidents'=>[$incident, array_replace($incident, [
            'id'=>'T-2','rule'=>'CORR-01','state'=>'open','severity'=>'critical','last_at'=>$now,
            'events'=>[$event, array_replace($event,['id'=>'E2','at'=>$now,'source'=>'systemd',
                'rule'=>'PERSIST-01','kind'=>'persistence.changed','detail'=>'unit']),
                array_replace($event,['id'=>'E2','at'=>$now,'source'=>'systemd','rule'=>'CORR-01',
                'kind'=>'persistence.changed','detail'=>'correlation'])],
        ])],
        'tools'=>[['id'=>'wazuh','group'=>'sensors','stage'=>'P1','status'=>'hint','adapter'=>'inactive',
             'access'=>'read','conflict'=>'none','profile'=>'offline','coverage'=>'0/1','last_success'=>0]],
    ];
}

final class FixtureView
{
    public string $npsBase = './';
    public function __construct(public array $npsSnapshot, public string $npsLang, public array $npsCatalog) {}

    public function render(): string
    {
        ob_start();
        require __DIR__ . '/../plesk/plib/views/scripts/index/index.phtml';
        return ob_get_clean();
    }
}

function renderFixture(array $snapshot, string $locale): string
{
    $catalog = json_decode(file_get_contents(__DIR__ . '/../contracts/tools.json'), true, 6, JSON_THROW_ON_ERROR);
    $view = new FixtureView($snapshot, $locale, $catalog);
    return '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        . '<title>NPS</title>' . $view->render();
}

if (realpath($argv[0]) === __FILE__) {
    $fixture = $argv[2] === 'none' ? Modules_Nps_Summary::failure('missing', 0)
        : Modules_Nps_Summary::decode(json_encode(synthetic()), 1700000068);
    echo renderFixture($fixture, $argv[1]);
}

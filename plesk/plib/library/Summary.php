<?php
declare(strict_types=1);

/** Read-only, bounded adapter for the agent's v1 projection. No input from HTTP. */
final class Modules_Nps_Summary
{
    private const LIMIT = 2097152;
    private const FILE = '/run/nps/plesk/summary.json';
    private const FIELDS = [
        'root' => [
            'v' => 'version', 'agent_version' => 'id', 'generated_at' => 'time',
            'hub' => ['configured', 'unconfigured'], 'updates' => ['manual', 'catalog', 'private'],
            'sources' => 'source', 'channels' => 'channel', 'incidents' => 'incident', 'tools' => 'tool',
        ],
        'source' => [
            'id' => 'id', 'status' => ['ok','partial','stale','denied','missing','error','unconfigured','gap'],
            'last_success' => 'time', 'last_event' => 'time', 'dropped' => 'counter', 'detail' => 'detail',
        ],
        'channel' => [
            'id' => 'id', 'status' => ['ready','pending','error','unconfigured'],
            'last_success' => 'time', 'pending' => 'counter',
        ],
        'incident' => [
            'id' => 'id', 'rule' => 'id', 'severity' => ['critical','high','medium','low','info'],
            'state' => ['open','acknowledged','investigating','resolved'],
            'first_at' => 'time', 'last_at' => 'time', 'revision' => 'counter', 'count' => 'counter',
            'events' => 'event',
        ],
        'event' => [
            'id' => 'id', 'at' => 'time', 'rule' => 'id', 'source' => 'id',
            'kind' => 'id', 'detail' => 'detail',
        ],
        'tool' => [
            'id' => 'id', 'group' => 'id', 'stage' => ['P0','P1','P2'],
            'status' => ['hint','manual','unverified','not_observed'],
            'adapter' => ['inactive','active','partial','unavailable'],
            'coverage' => 'text', 'access' => 'text', 'conflict' => 'text', 'profile' => 'text',
            'last_success' => 'time',
        ],
    ];
    private const CAPS = ['source'=>128, 'channel'=>16, 'incident'=>100, 'event'=>32, 'tool'=>256];

    public static function read(int $now): array
    {
        if (!function_exists('posix_getpwnam')) {
            return self::failure('denied', $now);
        }
        $account = posix_getpwnam('nps');
        if (!$account) {
            return self::failure('missing', $now);
        }
        $uid = $account['uid'];
        if ($uid === 0 || !function_exists('posix_geteuid') || posix_geteuid() === $uid) {
            return self::failure('denied', $now);
        }
        return self::load(self::FILE, $uid, $now);
    }

    private static function load(string $path, int $uid, int $now): array
    {
        // Only root and the publisher may replace any component of the fixed path.
        // Never open a suspect path, even if the current PHP process could read it.
        clearstatcache(true);
        foreach ([dirname($path, 3), dirname($path, 2), dirname($path)] as $dir) {
            $s = @lstat($dir);
            if (!$s) {
                return self::failure('missing', $now);
            }
            if (($s['mode'] & 0170022) !== 0040000 || !in_array($s['uid'], [0, $uid], true)
                || !@is_executable($dir)) {
                return self::failure('denied', $now);
            }
        }
        $before = @lstat($path);
        if (!$before) {
            return self::failure('missing', $now);
        }
        if ($before['uid'] !== $uid || $before['nlink'] !== 1 || ($before['mode'] & 0177137) !== 0100000
            || $before['size'] < 1 || $before['size'] > self::LIMIT) {
            return self::failure('unsafe', $now);
        }

        // Linux 'n' opens non-blocking if the publisher races us with a FIFO.
        $stream = @fopen($path, 'rbn');
        if (!$stream) {
            return self::failure('denied', $now);
        }
        try {
            if (!self::same($before, fstat($stream))) {
                return self::failure('changed', $now);
            }
            $raw = @stream_get_contents($stream, self::LIMIT + 1);
            clearstatcache(true);
            if ($raw === false || strlen($raw) !== $before['size']
                || !self::same($before, fstat($stream)) || !self::same($before, @lstat($path))) {
                return self::failure('changed', $now);
            }
        } finally {
            fclose($stream);
        }
        return self::decode($raw, $now);
    }

    private static function same(array $a, array|false $b): bool
    {
        foreach (['dev','ino','uid','gid','mode','nlink','size','mtime','ctime'] as $k) {
            if (!$b || $a[$k] !== $b[$k]) {
                return false;
            }
        }
        return true;
    }

    public static function decode(string $raw, int $now): array
    {
        if (strlen($raw) > self::LIMIT) {
            return self::failure('unsafe', $now);
        }
        try {
            $data = json_decode($raw, false, 10, JSON_THROW_ON_ERROR);
        } catch (JsonException $error) {
            return self::failure('invalid', $now);
        }
        if (($data->v ?? null) !== 1) {
            return self::failure('incompatible', $now);
        }
        if (!self::record($data, 'root')) {
            return self::failure('invalid', $now);
        }
        $age = $now - $data->generated_at;
        if ($age < -30 || $age > 60) {
            return self::failure($age < 0 ? 'future' : 'stale', $now, $data->generated_at);
        }
        return [
            'status'=>'ok', 'data'=>$data, 'checked'=>$now, 'generated'=>$data->generated_at,
            'expires'=>61 - $age,
        ];
    }

    public static function failure(string $reason, int $now, ?int $generated = null): array
    {
        return ['status'=>$reason, 'data'=>null, 'checked'=>$now, 'generated'=>$generated, 'expires'=>0];
    }

    private static function record(mixed $row, string $kind): bool
    {
        $fields = self::FIELDS[$kind];
        if (!($row instanceof stdClass) || count((array)$row) !== count($fields)) {
            return false;
        }
        foreach ($fields as $key => $type) {
            $value = $row->$key ?? null;
            if (is_array($type)) {
                if (!in_array($value, $type, true)) {
                    return false;
                }
            } elseif (isset(self::CAPS[$type])) {
                if (!is_array($value) || count($value) > self::CAPS[$type]) {
                    return false;
                }
                $seen = [];
                foreach ($value as $item) {
                    if (!self::record($item, $type)) {
                        return false;
                    }
                    // A single input observation may also produce a correlation hit.
                    $identity = $type === 'event' ? $item->id . ':' . $item->rule : $item->id;
                    if (isset($seen[$identity])) {
                        return false;
                    }
                    $seen[$identity] = true;
                }
            } elseif (!self::scalar($value, $type)) {
                return false;
            }
        }
        return $kind !== 'incident' || $row->first_at <= $row->last_at;
    }

    private static function scalar(mixed $value, string $type): bool
    {
        return match ($type) {
            'version' => $value === 1,
            'id' => is_string($value) && preg_match('/\A[a-zA-Z0-9._-]{1,64}\z/', $value) === 1,
            'time' => is_int($value) && $value >= 0 && $value <= 253402300799,
            'counter' => is_int($value) && $value >= 0,
            'detail', 'text' => is_string($value) && preg_match(
                '/\A[^\p{Cc}\p{Cf}]{0,' . ($type === 'text' ? 128 : 256) . '}\z/u', $value
            ) === 1,
            default => false,
        };
    }
}

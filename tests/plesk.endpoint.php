<?php
declare(strict_types=1);
// Minimal SDK double for the controller and CLI probe. Never package this file.
if (function_exists('posix_getpwnam')) {
    throw new Exception('Disable real account lookup in this fixture.');
}
function fixtureResult(): void
{
    echo 'STATUS-', http_response_code() ?: 200;
}

final class pm_Context
{
    public static function init(string $id): void
    {
        if ($id !== 'nps') {
            throw new Exception('Invalid plugin ID');
        }
    }

    public static function getBaseUrl(): string
    {
        return '/modules/nps/';
    }
}
final class pm_Session
{
    public static function isExist(): bool { return $GLOBALS['role'] !== 'none'; }
    public static function isImpersonated(): bool { return $GLOBALS['role'] === 'impersonated'; }
    public static function getClient(): self
    {
        if ($GLOBALS['role'] === 'error') {
            throw new Exception('must-not-leak');
        }
        return new self();
    }
    public function isAdmin(): bool { return in_array($GLOBALS['role'], ['admin','impersonated'], true); }
}
final class pm_Settings
{
    public static ?string $schema = null;
    public static function get(string $key): ?string { return self::$schema; }
    public static function set(string $key, ?string $value): void
    {
        if ($key !== 'schema') {
            throw new Exception('Unexpected key');
        }
        self::$schema = $value;
    }
}
final class pm_Extension
{
    public static function getById(string $id): self
    {
        if ($id !== 'nps') {
            throw new Exception('Bad extension');
        }
        return new self();
    }
    public function getVersion(): string { return '0.1.0'; }
    public function getRelease(): string { return '1'; }
    public function isActive(): bool { return true; }
}
final class pm_ProductInfo
{
    public static function getVersion(): string { return '18.0.70'; }
}
final class pm_Locale
{
    public static function getCode(): string { return 'pl-PL'; }
}
class pm_Controller_Action
{
    public object $view;
    protected $_accessLevel;
    public function init(): void
    {
        if ($this->_accessLevel !== 'admin') {
            throw new Exception('Wrong SDK permission');
        }
        $this->view = new stdClass();
    }
    public function getResponse(): self { return $this; }
    public function setHeader(string $key, string $value, bool $replace): void
    {
        if ($key !== 'Cache-Control' || !str_contains($value, 'no-store') || !$replace) {
            throw new Exception('Missing cache protection');
        }
    }
}

[$file,$root,$role,$method] = $argv;
if ($method === 'probe') {
    require "$root/plib/scripts/post-install.php";
    require "$root/plib/scripts/post-install.php";
    require "$root/plib/scripts/nps-health.php";
    require "$root/plib/scripts/pre-uninstall.php";
    if (pm_Settings::$schema !== null) {
        throw new Exception('Uninstall failed');
    }
    exit;
}
register_shutdown_function('fixtureResult');
$_SERVER['REQUEST_METHOD'] = $method;
$_GET = ['path'=>'INVALID', 'command'=>'IGNORE', 'action'=>'ack', 'lang'=>'../../bad'];
require "$root/plib/controllers/IndexController.php";
$controller = new IndexController();
$controller->init();
$controller->indexAction();
if ($controller->view->npsLang !== 'pl' || count($controller->view->npsCatalog) !== 196
    || $controller->view->npsSnapshot['status'] !== 'denied') {
    throw new Exception('Invalid controller response');
}
echo 'NPS-';

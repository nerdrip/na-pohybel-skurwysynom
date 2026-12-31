<?php
declare(strict_types=1);

require_once __DIR__ . '/../library/Summary.php';

final class IndexController extends pm_Controller_Action
{
    public function init(): void
    {
        header('Cache-Control: no-store, private');
        header('X-Content-Type-Options: nosniff');
        header('Referrer-Policy: no-referrer');

        try {
            $allowed = pm_Session::isExist() && pm_Session::getClient()->isAdmin()
                && !pm_Session::isImpersonated();
        } catch (Throwable $unavailable) {
            $allowed = false;
        }
        if (!$allowed) {
            http_response_code(403);
            exit;
        }
        // This extension has no HTTP writes, AJAX actions or public API.
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
            header('Allow: GET');
            http_response_code(405);
            exit;
        }
        $this->_accessLevel = 'admin';
        parent::init();
    }

    public function indexAction(): void
    {
        $this->getResponse()->setHeader('Cache-Control', 'no-store, private', true);
        $this->view->pageTitle = 'NPS';
        $this->view->npsBase = pm_Context::getBaseUrl();
        $this->view->npsLang = str_starts_with(strtolower(pm_Locale::getCode()), 'pl') ? 'pl' : 'en';
        $this->view->npsSnapshot = Modules_Nps_Summary::read(time());
        $this->view->npsCatalog = json_decode(
            file_get_contents(__DIR__ . '/../library/catalog.json'), true, 6, JSON_THROW_ON_ERROR
        );
    }
}

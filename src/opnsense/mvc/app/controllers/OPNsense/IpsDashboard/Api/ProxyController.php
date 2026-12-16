<?php

/*
 * IPS Dashboard — authenticated proxy to the local dashboard service.
 *
 * The dashboard is a Python service bound to 127.0.0.1:5637. Every request
 * reaches it only through this controller, so OPNsense's own login session,
 * ACL privilege ("Services: IPS Dashboard") and CSRF token checks apply
 * (ApiControllerBase::beforeExecuteRoute). API key + secret also works.
 *
 * URL layout (the iframe loads /api/ipsdashboard/proxy/):
 *   /api/ipsdashboard/proxy/                -> dashboard page  (indexAction)
 *   /api/ipsdashboard/proxy/activity        -> activity page
 *   /api/ipsdashboard/proxy/settings        -> settings page
 *   /api/ipsdashboard/proxy/reports         -> reports page
 *   /api/ipsdashboard/proxy/api/<path...>   -> JSON/CSV API    (apiAction)
 * Relative links inside the pages ("api/summary", "settings", ...) resolve
 * to these URLs, so the templates need no path changes.
 */

namespace OPNsense\IpsDashboard\Api;

use OPNsense\Base\ApiControllerBase;

class ProxyController extends ApiControllerBase
{
    private const UPSTREAM = 'http://127.0.0.1:5637';
    private const SECRET_FILE = '/var/db/ips-dashboard/proxy.secret';
    private const SECRET_HEADER = 'X-IpsDashboard-Proxy-Secret';
    private const PATH_RE = '/^[a-z0-9][a-z0-9\-\/]*$/';
    private const TIMEOUT = 180;

    public function indexAction()
    {
        return $this->forward('/');
    }

    public function activityAction()
    {
        return $this->forward('/activity');
    }

    public function settingsAction()
    {
        return $this->forward('/settings');
    }

    public function reportsAction()
    {
        return $this->forward('/reports');
    }

    public function apiAction(...$parts)
    {
        $path = implode('/', $parts);
        if ($path === '' || !preg_match(self::PATH_RE, $path) || strpos($path, '..') !== false) {
            $this->response->setStatusCode(404, 'Not Found');
            return ['status' => 404, 'message' => 'Not Found'];
        }
        return $this->forward('/api/' . $path);
    }

    private function forward(string $path)
    {
        $secret = @file_get_contents(self::SECRET_FILE);
        if ($secret === false || trim($secret) === '') {
            $this->response->setStatusCode(503, 'Service Unavailable');
            return ['status' => 503, 'message' => 'IPS Dashboard service is not running'];
        }

        $query = $_GET;
        unset($query['_url']);
        $url = self::UPSTREAM . $path . (empty($query) ? '' : '?' . http_build_query($query));
        $isPost = $this->request->isPost();

        $headers = [self::SECRET_HEADER . ': ' . trim($secret)];
        $ch = curl_init($url);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_HEADER, true);
        curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, 5);
        curl_setopt($ch, CURLOPT_TIMEOUT, self::TIMEOUT);
        curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);
        if ($isPost) {
            $body = file_get_contents('php://input');
            curl_setopt($ch, CURLOPT_POST, true);
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body === false ? '' : $body);
            $headers[] = 'Content-Type: application/json';
        }
        curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);

        $raw = curl_exec($ch);
        if ($raw === false) {
            $err = curl_error($ch);
            curl_close($ch);
            $this->getLogger()->error("ipsdashboard proxy: upstream error for {$path}: {$err}");
            $this->response->setStatusCode(502, 'Bad Gateway');
            return ['status' => 502, 'message' => 'IPS Dashboard service is not responding'];
        }
        $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $headerSize = curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        curl_close($ch);

        $respHeaders = substr($raw, 0, $headerSize);
        $content = (string)substr($raw, $headerSize);

        $contentType = 'application/json';
        foreach (explode("\r\n", $respHeaders) as $line) {
            $kv = explode(':', $line, 2);
            if (count($kv) != 2) {
                continue;
            }
            $name = strtolower(trim($kv[0]));
            $value = trim($kv[1]);
            if ($name === 'content-type') {
                $contentType = $value;
            } elseif ($name === 'content-disposition') {
                $this->response->setHeader('Content-Disposition', $value);
            }
        }

        if (stripos($contentType, 'text/html') === 0) {
            $content = $this->injectCsrf($content);
        }

        $this->response->setStatusCode((int)$status);
        $this->response->setHeader('Content-Type', $contentType);
        $this->response->setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
        $this->response->setHeader('X-Content-Type-Options', 'nosniff');
        $this->response->setHeader('X-Frame-Options', 'SAMEORIGIN');
        // Returned as a string: ApiControllerBase sends it verbatim.
        return $content;
    }

    /**
     * Make every non-GET fetch() from the page carry OPNsense's CSRF token.
     */
    private function injectCsrf(string $html): string
    {
        $token = json_encode((string)$this->security->getToken(), JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
        $script = '<script>(function(){var t=' . $token . ';var f=window.fetch;'
            . 'window.fetch=function(u,o){o=o||{};var m=(o.method||"GET").toUpperCase();'
            . 'if(m!=="GET"&&m!=="HEAD"){var h=new Headers(o.headers||{});h.set("X-CSRFToken",t);o.headers=h;}'
            . 'return f.call(this,u,o);};})();</script>';
        $pos = stripos($html, '<head>');
        if ($pos !== false) {
            return substr_replace($html, '<head>' . $script, $pos, 6);
        }
        return $script . $html;
    }
}

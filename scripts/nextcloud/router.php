<?php
// Fixed lab origin. Never choose a script from user input.
$_SERVER['HTTPS'] = 'on';
$_SERVER['HTTP_HOST'] = 'portal.atlas.example:18443';
$_SERVER['SERVER_PORT'] = '18443';
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if ($path === '/index.php/session-state') {
    // Only report a boolean for the disposable account, using Nextcloud's own session.
    $_SERVER['SCRIPT_NAME'] = '/index.php';
    $_SERVER['SCRIPT_FILENAME'] = '/srv/nc/index.php';
    $_SERVER['PHP_SELF'] = $path;
    $_SERVER['PATH_INFO'] = '/session-state';
    require '/srv/nc/lib/base.php';
    $user = \OC::$server->getUserSession()->getUser();
    header('Content-Type: application/json');
    header('Cache-Control: no-store');
    echo json_encode(['signedIn'=>$user !== null && $user->getUID() === 'lab']);
    return;
}
foreach (['/index.php','/remote.php','/ocs/v2.php','/ocs/v1.php','/status.php','/public.php'] as $script) {
    if ($path === $script || str_starts_with($path, $script.'/')) {
        $_SERVER['SCRIPT_NAME'] = $script;
        $_SERVER['SCRIPT_FILENAME'] = '/srv/nc'.$script;
        $_SERVER['PHP_SELF'] = $path;
        $_SERVER['PATH_INFO'] = substr($path, strlen($script));
        require $_SERVER['SCRIPT_FILENAME'];
        return;
    }
}
if (preg_match('#^/(apps|core|dist|themes)/[a-zA-Z0-9_/.@-]+\.(js|mjs|css|svg|png|webp|woff2|ico)$#D', $path)
    && !str_contains($path,'..')) {
    if (is_file('/srv/nc'.$path) && preg_match('/[.]m?js$/D',$path)) {
        header('Content-Type: text/javascript');
        if (str_contains($_SERVER['HTTP_ACCEPT_ENCODING'] ?? '', 'gzip')) {
            header('Content-Encoding: gzip');
            header('Vary: Accept-Encoding');
            echo gzencode(file_get_contents('/srv/nc'.$path), 3);
        } else {
            readfile('/srv/nc'.$path);
        }
        return;
    }
    return false;
}
http_response_code(404);

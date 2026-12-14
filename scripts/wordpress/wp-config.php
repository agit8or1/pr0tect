<?php
// Private socket and fixed canonical URL for this disposable network namespace.
define('DB_NAME', 'fixture');
define('DB_USER', 'root');
define('DB_PASSWORD', '');
define('DB_HOST', 'localhost:/tmp/db.sock');
define('DB_CHARSET', 'utf8mb4');
define('WP_HOME', 'https://portal.atlas.example');
define('WP_SITEURL', WP_HOME);
define('WP_HTTP_BLOCK_EXTERNAL', true);
define('DISALLOW_FILE_MODS', true);
define('DISABLE_WP_CRON', true);
define('AUTOMATIC_UPDATER_DISABLED', true);
$_SERVER['HTTPS'] = 'on';
$_SERVER['HTTP_HOST'] = 'portal.atlas.example';
$_SERVER['SERVER_PORT'] = '443';
$table_prefix = 'lab_';
require_once __DIR__.'/wp-settings.php';

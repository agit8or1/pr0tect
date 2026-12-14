<?php
define('WP_INSTALLING', true);
require '/srv/wp/wp-load.php';
require_once ABSPATH.'wp-admin/includes/upgrade.php';
add_filter('pre_wp_mail', '__return_true');
$result = wp_install('Local fixture', 'labeditor', 'lab@example.invalid', false, '', trim(stream_get_contents(STDIN)));
if (empty($result['user_id']) || get_option('active_plugins', [])) exit(1);
echo "WordPress ".$GLOBALS['wp_version']." installed locally with zero plugins\n";

<?php
/**
 * Uninstall script for Advanced Password Policy & Login Audit.
 *
 * Cleans up plugin options, user metadata, and scheduled WP-Cron events
 * when the plugin is deleted via the WordPress admin interface.
 *
 * @package Advanced_Password_Policy
 */

if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

/**
 * Remove all plugin data for the current site.
 */
function advpp_uninstall_cleanup_site() {
    // 1. Delete plugin options
    delete_option('advpp_settings');
    delete_option('advpp_login_log');

    // 2. Clear scheduled WP-Cron event
    wp_clear_scheduled_hook('advpp_daily_password_warning_event');
}

// Clean up user metadata (shared across all sites in Multisite)
$advpp_user_meta_keys = [
    '_advpp_password_last_changed',
    '_advpp_password_history',
    '_advpp_password_warning_sent',
    '_advpp_last_login',
    '_advpp_last_login_ip',
    '_advpp_login_lockouts',
];

foreach ($advpp_user_meta_keys as $advpp_meta_key) {
    delete_metadata('user', 0, $advpp_meta_key, '', true);
}

// Clean up site options and cron (single site or Multisite)
if (is_multisite()) {
    $advpp_site_ids = get_sites(['fields' => 'ids']);
    foreach ($advpp_site_ids as $advpp_site_id) {
        switch_to_blog((int) $advpp_site_id);
        advpp_uninstall_cleanup_site();
        restore_current_blog();
    }
} else {
    advpp_uninstall_cleanup_site();
}

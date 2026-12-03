<?php
/**
 * Plugin Name:       Advanced Password Policy & Login Audit
 * Plugin URI:        https://github.com/ramonromancastro/advanced-password-policy
 * Description:       Enforces password complexity with real-time validation, password history, configurable expiration policies, daily WP-Cron warnings, flexible LDAP/SSO exclusions, login logging, and WP-CLI commands.
 * Version:           2.7.1
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            Ramón Román Castro
 * Author URI:        https://www.rrc2software.org/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       advanced-password-policy
 */

if (!defined('ABSPATH')) {
    exit;
}

// =========================================================================
// 1. CONSTANTS, COMPATIBILITY (STANDARD & MU-PLUGIN) & CRON LIFECYCLE
// =========================================================================

define('ADVPP_VERSION', '2.7.1');
define('ADVPP_CRON_HOOK', 'advpp_daily_password_warning_event');
define('ADVPP_OPTION_KEY', 'advpp_settings');
define('ADVPP_LOG_OPTION_KEY', 'advpp_login_log');

define('ADVPP_META_LAST_CHANGED', '_advpp_password_last_changed');
define('ADVPP_META_HISTORY', '_advpp_password_history');
define('ADVPP_META_WARNING_SENT', '_advpp_password_warning_sent');
define('ADVPP_META_LAST_LOGIN', '_advpp_last_login');
define('ADVPP_META_LAST_LOGIN_IP', '_advpp_last_login_ip');
define('ADVPP_META_LOGIN_LOCKOUTS', '_advpp_login_lockouts');

/** Load the bundled translations for standard and must-use plugin installations. */
function advpp_load_textdomain() {
    $domain = 'advanced-password-policy';
    $locales = array_unique([determine_locale(), get_locale()]);
    foreach ($locales as $locale) {
        $mofile = __DIR__ . '/languages/' . $domain . '-' . $locale . '.mo';
        if (is_readable($mofile)) {
            load_textdomain($domain, $mofile);
            return;
        }

        $global_mofile = WP_LANG_DIR . '/plugins/' . $domain . '-' . $locale . '.mo';
        if (is_readable($global_mofile)) {
            load_textdomain($domain, $global_mofile);
            return;
        }
    }
}
add_action('init', 'advpp_load_textdomain', 0);

/**
 * Activation / Deactivation hooks (standard plugin installation).
 */
register_activation_hook(__FILE__, function () {
    if (!wp_next_scheduled(ADVPP_CRON_HOOK)) {
        wp_schedule_event(time(), 'daily', ADVPP_CRON_HOOK);
    }
    add_option(ADVPP_OPTION_KEY, advpp_default_settings());
});

register_deactivation_hook(__FILE__, function () {
    wp_clear_scheduled_hook(ADVPP_CRON_HOOK);
});

/**
 * Fallback cron registration for mu-plugins (where activation hooks do not fire).
 */
add_action('init', function () {
    if (!wp_next_scheduled(ADVPP_CRON_HOOK)) {
        wp_schedule_event(time(), 'daily', ADVPP_CRON_HOOK);
    }
});

// =========================================================================
// 2. DEFAULTS, SETTINGS & EXCLUSION ENGINE
// =========================================================================

function advpp_default_settings() {
    return [
        'min_length'          => 13,
        'require_uppercase'   => 1,
        'require_lowercase'   => 1,
        'require_number'      => 1,
        'require_symbol'      => 1,
        'expire_days'         => 90,
        'warning_days'        => 7,
        'warning_email_batch_size' => 100,
        'history_count'       => 5,
        'log_retention_days'  => 30,
        'max_login_attempts'  => 5,
        'login_lockout_minutes' => 15,
        'login_attempt_window_minutes' => 15,
        'lockout_email_enabled' => 0,
        'lockout_email_recipient' => get_option('admin_email', ''),
        'lockout_email_subject' => 'Login lockout on {{site_name}}',
        'lockout_email_body' => "A login lockout has been triggered.\n\nUser: {{username}}\nIP address: {{ip}}\nDate: {{date}}\nTime: {{time}}\nSite: {{site_name}}",
        'block_policy'        => 'redirect', // 'redirect', 'die', 'notice'
        'excluded_roles'      => [],
        'excluded_meta_rules' => "authenticated_by=ldap\nmo_ldap_user_dn\nadi_samaccountname\nsimple_ldap_login_dn\nauthldap_dn",
        'log_max_entries'     => 100,
    ];
}

function advpp_get_settings() {
    $stored = get_option(ADVPP_OPTION_KEY, []);
    if (!is_array($stored)) {
        $stored = [];
    }
    $settings = wp_parse_args($stored, advpp_default_settings());
    $settings['min_length'] = max(6, min(256, absint($settings['min_length'])));
    $settings['history_count'] = min(20, absint($settings['history_count']));
    $settings['log_max_entries'] = max(10, min(1000, absint($settings['log_max_entries'])));
    $settings['log_retention_days'] = min(3650, absint($settings['log_retention_days']));
    $settings['warning_email_batch_size'] = max(1, min(1000, absint($settings['warning_email_batch_size'])));
    $settings['max_login_attempts'] = min(100, absint($settings['max_login_attempts']));
    $settings['login_lockout_minutes'] = max(1, min(1440, absint($settings['login_lockout_minutes'])));
    $settings['login_attempt_window_minutes'] = max(1, min(1440, absint($settings['login_attempt_window_minutes'])));
    $settings['lockout_email_enabled'] = empty($settings['lockout_email_enabled']) ? 0 : 1;
    $settings['lockout_email_recipient'] = is_scalar($settings['lockout_email_recipient'])
        ? sanitize_email((string) $settings['lockout_email_recipient'])
        : '';
    $settings['lockout_email_subject'] = is_scalar($settings['lockout_email_subject'])
        ? sanitize_text_field((string) $settings['lockout_email_subject'])
        : '';
    $settings['lockout_email_body'] = is_scalar($settings['lockout_email_body'])
        ? sanitize_textarea_field((string) $settings['lockout_email_body'])
        : '';
    return $settings;
}

/** Send a login-lockout notification immediately without allowing mail errors to interrupt authentication. */
function advpp_send_login_lockout_notification($details) {
    if (!is_array($details)) {
        return;
    }

    $settings = advpp_get_settings();
    $recipient = $settings['lockout_email_recipient'];
    if (empty($settings['lockout_email_enabled']) || !is_email($recipient)) {
        return;
    }

    $timestamp = absint($details['timestamp'] ?? 0);
    $replacements = [
        '{{ip}}'        => sanitize_text_field((string) ($details['ip'] ?? '')),
        '{{username}}'  => sanitize_text_field((string) ($details['username'] ?? '')),
        '{{date}}'      => $timestamp ? wp_date(get_option('date_format'), $timestamp) : '',
        '{{time}}'      => $timestamp ? wp_date(get_option('time_format'), $timestamp) : '',
        '{{site_name}}' => wp_specialchars_decode(get_bloginfo('name'), ENT_QUOTES),
    ];
    $subject = sanitize_text_field(strtr($settings['lockout_email_subject'], $replacements));
    $body = strtr($settings['lockout_email_body'], $replacements);

    try {
        wp_mail($recipient, $subject, $body, ['Content-Type: text/plain; charset=UTF-8']);
    } catch (Throwable $exception) {
        // Mail delivery is best-effort and must not break the login request.
    }
}

/** Return the user's current password-expiration compliance state. */
function advpp_get_user_compliance_state($user_id, $settings, $now = null, $is_excluded = null) {
    $now = $now === null ? time() : (int) $now;
    $is_excluded = $is_excluded === null ? advpp_is_user_excluded($user_id) : (bool) $is_excluded;
    if ($is_excluded) {
        return ['status' => 'excluded', 'days_left' => null, 'expires_at' => null];
    }
    if ((int) $settings['expire_days'] <= 0) {
        return ['status' => 'disabled', 'days_left' => null, 'expires_at' => null];
    }

    $last_changed = (int) get_user_meta($user_id, ADVPP_META_LAST_CHANGED, true);
    if ($last_changed <= 0) {
        return ['status' => 'not_initialized', 'days_left' => null, 'expires_at' => null];
    }

    $expires_at = $last_changed + ((int) $settings['expire_days'] * DAY_IN_SECONDS);
    $days_left = (int) ceil(($expires_at - $now) / DAY_IN_SECONDS);
    if ($days_left <= 0) {
        $status = 'expired';
    } elseif ((int) $settings['warning_days'] > 0 && $days_left <= (int) $settings['warning_days']) {
        $status = 'expiring';
    } else {
        $status = 'compliant';
    }
    return ['status' => $status, 'days_left' => $days_left, 'expires_at' => $expires_at];
}

/** Iterate through all WordPress users in bounded batches. */
function advpp_for_each_user($callback, $batch_size = 250) {
    $batch_size = max(1, absint($batch_size));
    $offset = 0;
    do {
        $users = get_users([
            'number' => $batch_size,
            'offset' => $offset,
            'orderby' => 'ID',
            'order' => 'ASC',
            'fields' => 'all',
        ]);
        foreach ($users as $user) {
            $callback($user);
        }
        $count = count($users);
        $offset += $batch_size;
    } while ($count === $batch_size);
}

/** Build a paginated compliance report by scanning users without loading them all at once. */
function advpp_get_compliance_report($settings, $status_filter = 'all', $page = 1, $per_page = 50) {
    $statuses = ['compliant', 'expiring', 'expired', 'not_initialized', 'excluded', 'disabled'];
    $counts = array_fill_keys($statuses, 0);
    $rows = [];
    $matching_count = 0;
    $start = (max(1, absint($page)) - 1) * $per_page;
    $now = time();

    advpp_for_each_user(static function ($user) use ($settings, $status_filter, &$counts, &$rows, &$matching_count, $start, $per_page, $now) {
        $state = advpp_get_user_compliance_state($user->ID, $settings, $now);
        $counts[$state['status']]++;
        if ($status_filter !== 'all' && $state['status'] !== $status_filter) {
            return;
        }
        if ($matching_count >= $start && count($rows) < $per_page) {
            $rows[] = ['user' => $user, 'state' => $state];
        }
        $matching_count++;
    });

    return ['counts' => $counts, 'rows' => $rows, 'matching_count' => $matching_count, 'total_count' => array_sum($counts)];
}

/** Compare current and proposed policy status for each account. */
function advpp_preview_policy_impact($current_settings, $proposed_settings) {
    $changed_count = 0;
    $status_changed_count = 0;
    $transitions = [];
    $examples = [];
    $now = time();
    advpp_for_each_user(static function ($user) use ($current_settings, $proposed_settings, &$changed_count, &$status_changed_count, &$transitions, &$examples, $now) {
        $before_excluded = advpp_is_user_excluded($user->ID, $current_settings);
        $after_excluded = advpp_is_user_excluded($user->ID, $proposed_settings);
        $before = advpp_get_user_compliance_state($user->ID, $current_settings, $now, $before_excluded);
        $after = advpp_get_user_compliance_state($user->ID, $proposed_settings, $now, $after_excluded);
        $status_changed = $before['status'] !== $after['status'];
        $expiration_changed = $before['expires_at'] !== $after['expires_at'];
        if (!$status_changed && !$expiration_changed) {
            return;
        }
        $changed_count++;
        if ($status_changed) {
            $status_changed_count++;
            $transition = $before['status'] . '|' . $after['status'];
            $transitions[$transition] = ($transitions[$transition] ?? 0) + 1;
        }
        if (count($examples) < 20) {
            $examples[] = [
                'login' => $user->user_login,
                'before' => $before,
                'after' => $after,
            ];
        }
    });
    return [
        'changed_count' => $changed_count,
        'status_changed_count' => $status_changed_count,
        'transitions' => $transitions,
        'examples' => $examples,
    ];
}

/** Human-readable labels for compliance states. */
function advpp_compliance_status_label($status) {
    $labels = [
        'compliant' => __('Compliant', 'advanced-password-policy'),
        'expiring' => __('Expiring soon', 'advanced-password-policy'),
        'expired' => __('Expired', 'advanced-password-policy'),
        'not_initialized' => __('Not initialized', 'advanced-password-policy'),
        'excluded' => __('Excluded (LDAP/Role)', 'advanced-password-policy'),
        'disabled' => __('Expiration disabled', 'advanced-password-policy'),
    ];
    return $labels[$status] ?? __('Unknown', 'advanced-password-policy');
}

/** Explain the conditions used for each password-expiration compliance state. */
function advpp_compliance_status_description($status, $settings) {
    $descriptions = [
        'compliant' => sprintf(
            /* translators: %d: configured number of days before expiration for warnings */
            __('The password is not expired and is outside the configured %d-day warning period.', 'advanced-password-policy'),
            absint($settings['warning_days'])
        ),
        'expiring' => sprintf(
            /* translators: %d: configured warning period in days */
            __('The password expires within the next %d day(s), but has not expired yet.', 'advanced-password-policy'),
            absint($settings['warning_days'])
        ),
        'expired' => __('The configured password lifetime has ended or passed.', 'advanced-password-policy'),
        'not_initialized' => __('The password change date is not recorded, so expiration cannot be calculated until the user signs in successfully or changes the password.', 'advanced-password-policy'),
        'excluded' => __('The account matches an excluded role or user-meta rule, so password expiration is not enforced for it.', 'advanced-password-policy'),
        'disabled' => __('Password expiration is disabled globally because Password Expire Days is set to 0.', 'advanced-password-policy'),
    ];
    return $descriptions[$status] ?? '';
}

/** Prevent spreadsheet formulas when exporting account data as CSV. */
function advpp_csv_safe_cell($value) {
    $value = (string) $value;
    return preg_match('/^[\x00-\x20]*[=+@\-]/', $value) ? "'" . $value : $value;
}

/**
 * Checks whether a user is excluded from password policies (LDAP, SSO, Role, or custom filter).
 *
 * @param int $user_id WordPress user ID.
 * @return bool
 */
function advpp_is_user_excluded($user_id, $settings_override = null) {
    $user_id = absint($user_id);
    if (!$user_id) {
        return false;
    }

    $settings = is_array($settings_override)
        ? wp_parse_args($settings_override, advpp_get_settings())
        : advpp_get_settings();
    $excluded = false;

    // 1. Check excluded roles
    if (!empty($settings['excluded_roles']) && is_array($settings['excluded_roles'])) {
        $user = get_userdata($user_id);
        if ($user && !empty($user->roles) && array_intersect($user->roles, $settings['excluded_roles'])) {
            $excluded = true;
        }
    }

    // 2. Check custom user_meta rules ("meta_key=meta_value" or "meta_key")
    if (!$excluded && !empty($settings['excluded_meta_rules'])) {
        $lines = preg_split('/\r\n|\r|\n/', (string) $settings['excluded_meta_rules']);
        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '' || strpos($line, '#') === 0) {
                continue;
            }

            if (strpos($line, '=') !== false) {
                list($meta_key, $expected_value) = array_map('trim', explode('=', $line, 2));
                $actual_value = get_user_meta($user_id, $meta_key, true);
                if (strtolower((string) $actual_value) === strtolower($expected_value)) {
                    $excluded = true;
                    break;
                }
            } else {
                $actual_value = get_user_meta($user_id, $line, true);
                if (!empty($actual_value)) {
                    $excluded = true;
                    break;
                }
            }
        }
    }

    /**
     * Filter whether a user should be excluded from password policies.
     *
     * @param bool $excluded Whether the user is excluded.
     * @param int  $user_id  User ID.
     */
    return (bool) apply_filters('advpp_is_user_excluded', $excluded, $user_id);
}

/**
 * Helper to get client IP safely.
 */
function advpp_get_client_ip() {
    $ip = isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '0.0.0.0';
    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
}

/** Build a privacy-preserving transient key for one username and source IP. */
function advpp_login_attempt_key($prefix, $username, $ip = null) {
    $ip = $ip === null ? advpp_get_client_ip() : $ip;
    $username = is_scalar($username) ? (string) $username : '';
    $identity = strtolower(trim($username)) . '|' . (string) $ip;
    return $prefix . substr(hash_hmac('sha256', $identity, wp_salt('auth')), 0, 40);
}

/** Return the remaining lockout time in minutes, or zero when not locked. */
function advpp_login_lockout_remaining($username, $ip = null) {
    if (!is_scalar($username) || trim((string) $username) === '') {
        return 0;
    }
    $expires = (int) get_transient(advpp_login_attempt_key('advpp_login_lock_', $username, $ip));
    return $expires > time() ? max(1, (int) ceil(($expires - time()) / MINUTE_IN_SECONDS)) : 0;
}

/** Get a user's active lockouts, removing records whose transient has expired. */
function advpp_get_active_login_lockouts($user_id) {
    $lockouts = get_user_meta($user_id, ADVPP_META_LOGIN_LOCKOUTS, true);
    if (!is_array($lockouts)) {
        return [];
    }

    $stored_count = count($lockouts);
    $active = [];
    foreach ($lockouts as $lock_key => $record) {
        $expires = is_array($record) && isset($record['expires']) ? absint($record['expires']) : 0;
        $lock_value = get_transient($lock_key);
        if ($expires > time() && (int) $lock_value === $expires) {
            $active[$lock_key] = $record;
            continue;
        }
        delete_transient($lock_key);
        if (is_array($record) && !empty($record['attempt_key'])) {
            delete_transient($record['attempt_key']);
        }
        unset($lockouts[$lock_key]);
    }

    if (count($active) !== $stored_count) {
        update_user_meta($user_id, ADVPP_META_LOGIN_LOCKOUTS, $lockouts);
    }
    return $active;
}

/** Index a lockout against its WordPress user so administrators can inspect and clear it. */
function advpp_register_user_login_lockout($user_id, $lock_key, $attempt_key, $expires) {
    $lockouts = get_user_meta($user_id, ADVPP_META_LOGIN_LOCKOUTS, true);
    if (!is_array($lockouts)) {
        $lockouts = [];
    }
    $lockouts[$lock_key] = [
        'expires' => absint($expires),
        'attempt_key' => $attempt_key,
    ];
    update_user_meta($user_id, ADVPP_META_LOGIN_LOCKOUTS, $lockouts);
}

/** Clear every tracked username/IP lockout for a user. */
function advpp_clear_user_login_lockouts($user_id) {
    $lockouts = get_user_meta($user_id, ADVPP_META_LOGIN_LOCKOUTS, true);
    if (!is_array($lockouts)) {
        delete_user_meta($user_id, ADVPP_META_LOGIN_LOCKOUTS);
        return false;
    }
    foreach ($lockouts as $lock_key => $record) {
        delete_transient($lock_key);
        if (is_array($record) && !empty($record['attempt_key'])) {
            delete_transient($record['attempt_key']);
        }
    }
    delete_user_meta($user_id, ADVPP_META_LOGIN_LOCKOUTS);
    return !empty($lockouts);
}

/** Reject locked username/IP pairs before WordPress checks the supplied password. */
add_filter('authenticate', function ($user, $username, $password) {
    if (!is_scalar($username) || trim((string) $username) === '') {
        return $user;
    }
    $settings = advpp_get_settings();
    if ($settings['max_login_attempts'] <= 0) {
        return $user;
    }
    $remaining = advpp_login_lockout_remaining($username);
    if ($remaining > 0) {
        // Override errors from earlier authentication callbacks so the active lockout wins.
        return new WP_Error(
            'advpp_login_locked',
            sprintf(
                /* translators: %d: minutes remaining in the login lockout */
                __('0 attempts remaining. Try again in about %d minute(s).', 'advanced-password-policy'),
                $remaining
            )
        );
    }
    return $user;
}, 5, 3);

// =========================================================================
// 3. ADMIN GUI (SETTINGS, USER AUDIT & LOGIN LOG)
// =========================================================================

/**
 * Enqueue admin header styles only on the plugin's settings page.
 */
add_action('admin_enqueue_scripts', function ($hook_suffix) {
    if ($hook_suffix !== 'toplevel_page_advpp-settings') {
        return;
    }

    wp_register_style('advpp-admin-ui', false, [], ADVPP_VERSION);
    wp_enqueue_style('advpp-admin-ui');

    $css = '
        .advpp-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 16px;
            background: #fff;
            border: 1px solid #c3c4c7;
            border-left: 4px solid #2271b1;
            border-radius: 4px;
            padding: 18px 22px;
            margin: 15px 0 18px;
            box-shadow: 0 1px 1px rgba(0, 0, 0, 0.04);
        }
        .advpp-header-main {
            display: flex;
            align-items: center;
            gap: 16px;
            max-width: 780px;
        }
        .advpp-logo {
            flex-shrink: 0;
            width: 52px;
            height: 52px;
            display: flex;
            align-items: center;
            justify-content: center;
            background: #f0f6fc;
            border: 1px solid #c5d9ed;
            border-radius: 8px;
        }
        .advpp-title-row {
            display: flex;
            align-items: center;
            flex-wrap: wrap;
            gap: 8px;
            margin-bottom: 4px;
        }
        .advpp-header h1 {
            margin: 0;
            padding: 0;
            font-size: 20px;
            font-weight: 600;
            line-height: 1.3;
        }
        .advpp-badge {
            display: inline-block;
            padding: 2px 8px;
            font-size: 11px;
            font-weight: 600;
            line-height: 1.6;
            border-radius: 12px;
            background: #f0f0f1;
            color: #3c434a;
            border: 1px solid #dcdcde;
        }
        .advpp-badge--version {
            background: #2271b1;
            color: #fff;
            border-color: #2271b1;
        }
        .advpp-badge--mu {
            background: #edfaef;
            color: #007017;
            border-color: #b8e6bf;
        }
        .advpp-description {
            margin: 0;
            color: #50575e;
            font-size: 13px;
            line-height: 1.5;
        }
        .advpp-header-meta {
            display: flex;
            flex-direction: column;
            align-items: flex-end;
            gap: 6px;
            font-size: 12px;
            color: #50575e;
        }
        .advpp-header-links a {
            text-decoration: none;
            margin-left: 10px;
        }
    ';

    wp_add_inline_style('advpp-admin-ui', $css);
    wp_register_script('advpp-admin-pagination', false, [], ADVPP_VERSION, true);
    wp_enqueue_script('advpp-admin-pagination');
    wp_add_inline_script('advpp-admin-pagination', '
        document.addEventListener("keydown", function(e) {
            if (e.target && e.target.id === "current-page-selector" && e.key === "Enter") {
                e.preventDefault();
                const max  = parseInt(e.target.dataset.totalPages, 10) || 1;
                let target = parseInt(e.target.value, 10) || 1;
                target     = Math.max(1, Math.min(max, target));
                const url  = new URL(e.target.dataset.baseUrl, window.location.origin);
                url.searchParams.set("paged", target);
                window.location.href = url.toString();
            }
        });
    ');
});

add_action('admin_menu', function () {
    add_menu_page(
        'Advanced Password Policy & Login Audit',
        'Password Policy',
        'manage_options',
        'advpp-settings',
        'advpp_render_admin_page',
        'dashicons-lock',
        81
    );
});

/**
 * Handle audit actions (Single, Bulk Force Expire / Reset Timer & Clear Log).
 */
add_action('admin_init', function () {
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Page slug routing before nonce checks below.
    $page = isset($_GET['page']) ? sanitize_key(wp_unslash($_GET['page'])) : '';
    if (!current_user_can('manage_options') || $page !== 'advpp-settings') {
        return;
    }

    // Export the current compliance report as a spreadsheet-safe CSV.
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Nonce and capability are verified below.
    if (isset($_GET['advpp_export_compliance'])) {
        check_admin_referer('advpp_export_compliance');
        $allowed_statuses = ['all', 'compliant', 'expiring', 'expired', 'not_initialized', 'excluded', 'disabled'];
        $status_filter = isset($_GET['compliance_status']) ? sanitize_key(wp_unslash($_GET['compliance_status'])) : 'all';
        if (!in_array($status_filter, $allowed_statuses, true)) {
            $status_filter = 'all';
        }

        nocache_headers();
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="password-policy-compliance-' . gmdate('Y-m-d') . '.csv"');
        $output = fopen('php://output', 'w');
        if ($output === false) {
            wp_die(esc_html__('Unable to create the compliance export.', 'advanced-password-policy'));
        }
        fputcsv($output, ['Username', 'Email', 'Roles', 'Status', 'Days Remaining', 'Expiration Date']);
        $settings = advpp_get_settings();
        $now = time();
        advpp_for_each_user(static function ($user) use ($output, $settings, $status_filter, $now) {
            $state = advpp_get_user_compliance_state($user->ID, $settings, $now);
            if ($status_filter !== 'all' && $state['status'] !== $status_filter) {
                return;
            }
            fputcsv($output, [
                advpp_csv_safe_cell($user->user_login),
                advpp_csv_safe_cell($user->user_email),
                advpp_csv_safe_cell(implode(', ', (array) $user->roles)),
                advpp_csv_safe_cell(wp_strip_all_tags(advpp_compliance_status_label($state['status']))),
                $state['days_left'] === null ? '' : $state['days_left'],
                $state['expires_at'] ? wp_date('Y-m-d H:i:s', $state['expires_at']) : '',
            ]);
        });
        exit;
    }

    // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only pagination parameter.
    $paged = isset($_GET['paged']) ? max(1, absint(wp_unslash($_GET['paged']))) : 1;

    // 1. Single-user actions
    if (isset($_GET['advpp_action'], $_GET['user_id'])) {
        $action  = sanitize_key(wp_unslash($_GET['advpp_action']));
        $user_id = absint(wp_unslash($_GET['user_id']));
        check_admin_referer('advpp_user_action_' . $user_id);

        if ($action === 'force_expire') {
            update_user_meta($user_id, ADVPP_META_LAST_CHANGED, 1);
            delete_user_meta($user_id, ADVPP_META_WARNING_SENT);
            wp_safe_redirect(add_query_arg(['page' => 'advpp-settings', 'tab' => 'audit', 'paged' => $paged, 'advpp_msg' => 'expired'], admin_url('admin.php')));
            exit;
        }

        if ($action === 'reset_timer') {
            update_user_meta($user_id, ADVPP_META_LAST_CHANGED, time());
            delete_user_meta($user_id, ADVPP_META_WARNING_SENT);
            wp_safe_redirect(add_query_arg(['page' => 'advpp-settings', 'tab' => 'audit', 'paged' => $paged, 'advpp_msg' => 'reset'], admin_url('admin.php')));
            exit;
        }

        if ($action === 'unlock_login') {
            advpp_clear_user_login_lockouts($user_id);
            wp_safe_redirect(add_query_arg(['page' => 'advpp-settings', 'tab' => 'audit', 'paged' => $paged, 'advpp_msg' => 'login_unlocked'], admin_url('admin.php')));
            exit;
        }
    }

    // 2. Bulk user actions
    if (isset($_POST['advpp_bulk_apply'])) {
        check_admin_referer('advpp_bulk_user_action', 'advpp_bulk_nonce');

        $bulk_action = isset($_POST['advpp_bulk_action']) ? sanitize_key(wp_unslash($_POST['advpp_bulk_action'])) : '';
        $user_ids    = (isset($_POST['advpp_user_ids']) && is_array($_POST['advpp_user_ids']))
            ? array_map('absint', wp_unslash($_POST['advpp_user_ids']))
            : [];

        $user_ids = array_filter($user_ids);
        $count    = 0;

        if ($bulk_action === 'unlock_login' && !empty($user_ids)) {
            foreach ($user_ids as $uid) {
                if (advpp_clear_user_login_lockouts($uid)) {
                    $count++;
                }
            }
            wp_safe_redirect(add_query_arg([
                'page' => 'advpp-settings',
                'tab' => 'audit',
                'paged' => $paged,
                'advpp_msg' => 'bulk_login_unlocked',
                'advpp_count' => $count,
            ], admin_url('admin.php')));
            exit;
        }

        if (in_array($bulk_action, ['force_expire', 'reset_timer'], true) && !empty($user_ids)) {
            $now = time();
            foreach ($user_ids as $uid) {
                if (advpp_is_user_excluded($uid)) {
                    continue;
                }
                if ($bulk_action === 'force_expire') {
                    update_user_meta($uid, ADVPP_META_LAST_CHANGED, 1);
                } else {
                    update_user_meta($uid, ADVPP_META_LAST_CHANGED, $now);
                }
                delete_user_meta($uid, ADVPP_META_WARNING_SENT);
                $count++;
            }

            $msg = ($bulk_action === 'force_expire') ? 'bulk_expired' : 'bulk_reset';
            wp_safe_redirect(add_query_arg([
                'page'        => 'advpp-settings',
                'tab'         => 'audit',
                'paged'       => $paged,
                'advpp_msg'   => $msg,
                'advpp_count' => $count,
            ], admin_url('admin.php')));
            exit;
        }

        wp_safe_redirect(add_query_arg([
            'page'      => 'advpp-settings',
            'tab'       => 'audit',
            'paged'     => $paged,
            'advpp_msg' => 'bulk_none',
        ], admin_url('admin.php')));
        exit;
    }

    // 3. Clear login log
    if (isset($_POST['advpp_clear_log'])) {
        check_admin_referer('advpp_clear_log_nonce');
        update_option(ADVPP_LOG_OPTION_KEY, []);
        wp_safe_redirect(add_query_arg(['page' => 'advpp-settings', 'tab' => 'log', 'advpp_msg' => 'log_cleared'], admin_url('admin.php')));
        exit;
    }
});

/**
 * Render the branded plugin header with inline SVG logo, version, and system status.
 */
function advpp_render_admin_header() {
    $is_mu = defined('WPMU_PLUGIN_DIR') && strpos(wp_normalize_path(__FILE__), wp_normalize_path(WPMU_PLUGIN_DIR)) === 0;
    $next_cron = wp_next_scheduled(ADVPP_CRON_HOOK);

    $svg_logo = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="34" height="34" fill="none" aria-hidden="true" focusable="false">
        <path d="M24 4L8 10v12c0 10.5 6.8 20.2 16 22 9.2-1.8 16-11.5 16-22V10L24 4z" fill="#2271b1" />
        <rect x="17" y="21" width="14" height="11" rx="2" fill="#ffffff" />
        <path d="M20 21v-3a4 4 0 0 1 8 0v3" stroke="#ffffff" stroke-width="2.5" stroke-linecap="round" />
        <circle cx="24" cy="26.5" r="1.5" fill="#2271b1" />
    </svg>';

    $allowed_svg = [
        'svg'    => [
            'xmlns'       => true,
            'viewbox'     => true,
            'width'       => true,
            'height'      => true,
            'fill'        => true,
            'aria-hidden' => true,
            'focusable'   => true,
        ],
        'path'   => [
            'd'               => true,
            'fill'            => true,
            'stroke'          => true,
            'stroke-width'    => true,
            'stroke-linecap'  => true,
            'stroke-linejoin' => true,
        ],
        'rect'   => [
            'x'      => true,
            'y'      => true,
            'width'  => true,
            'height' => true,
            'rx'     => true,
            'fill'   => true,
        ],
        'circle' => [
            'cx'   => true,
            'cy'   => true,
            'r'    => true,
            'fill' => true,
        ],
    ];
    ?>
    <div class="advpp-header">
        <div class="advpp-header-main">
            <div class="advpp-logo">
                <?php echo wp_kses($svg_logo, $allowed_svg); ?>
            </div>
            <div>
                <div class="advpp-title-row">
                    <h1><?php echo esc_html('Advanced Password Policy & Login Audit'); ?></h1>
                    <span class="advpp-badge advpp-badge--version">
                        <?php echo esc_html('v' . ADVPP_VERSION); ?>
                    </span>
                    <span class="advpp-badge <?php echo $is_mu ? 'advpp-badge--mu' : ''; ?>">
                        <?php echo $is_mu ? esc_html__('MU-Plugin', 'advanced-password-policy') : esc_html__('Standard Plugin', 'advanced-password-policy'); ?>
                    </span>
                </div>
                <p class="advpp-description">
                    <?php esc_html_e('Enforces password complexity, rotation history, configurable expiration blocking, daily WP-Cron reminders, flexible LDAP/SSO exclusions, and login auditing.', 'advanced-password-policy'); ?>
                </p>
            </div>
        </div>
        <div class="advpp-header-meta">
            <div>
                <strong><?php esc_html_e('Next WP-Cron Check:', 'advanced-password-policy'); ?></strong>
                <?php
                if ($next_cron) {
                    echo esc_html(wp_date(get_option('date_format') . ' ' . get_option('time_format'), $next_cron));
                } else {
                    esc_html_e('Not scheduled', 'advanced-password-policy');
                }
                ?>
            </div>
            <div class="advpp-header-links">
                <a href="<?php echo esc_url('https://github.com/ramonromancastro/advanced-password-policy'); ?>" target="_blank" rel="noopener noreferrer">
                    <?php esc_html_e('GitHub Repository', 'advanced-password-policy'); ?> &#8599;
                </a>
                <a href="<?php echo esc_url('https://github.com/ramonromancastro/advanced-password-policy'); ?>" target="_blank" rel="noopener noreferrer">
                    <?php esc_html_e('WP-CLI Docs', 'advanced-password-policy'); ?> &#8599;
                </a>
            </div>
        </div>
    </div>
    <hr class="wp-header-end">
    <?php
}

function advpp_render_admin_page() {
    if (!current_user_can('manage_options')) {
        return;
    }

    // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only tab navigation parameter.
    $active_tab = isset($_GET['tab']) ? sanitize_key(wp_unslash($_GET['tab'])) : 'settings';
    $submitted_settings = null;
    $policy_preview = null;

    // Handle Settings Save (sanitize each field individually, never process raw $_POST array directly)
    if ($active_tab === 'settings' && isset($_POST['advpp_settings']) && is_array($_POST['advpp_settings'])) {
        check_admin_referer('advpp_settings_save', 'advpp_nonce');

        $allowed_policies = ['redirect', 'die', 'notice'];

        $min_length        = isset($_POST['advpp_settings']['min_length']) ? max(6, absint(wp_unslash($_POST['advpp_settings']['min_length']))) : 13;
        $min_length        = min(256, $min_length);
        $require_uppercase = isset($_POST['advpp_settings']['require_uppercase']) ? 1 : 0;
        $require_lowercase = isset($_POST['advpp_settings']['require_lowercase']) ? 1 : 0;
        $require_number    = isset($_POST['advpp_settings']['require_number']) ? 1 : 0;
        $require_symbol    = isset($_POST['advpp_settings']['require_symbol']) ? 1 : 0;
        $expire_days       = isset($_POST['advpp_settings']['expire_days']) ? absint(wp_unslash($_POST['advpp_settings']['expire_days'])) : 90;
        $warning_days      = isset($_POST['advpp_settings']['warning_days']) ? absint(wp_unslash($_POST['advpp_settings']['warning_days'])) : 7;
        $warning_email_batch_size = isset($_POST['advpp_settings']['warning_email_batch_size']) ? max(1, min(1000, absint(wp_unslash($_POST['advpp_settings']['warning_email_batch_size'])))) : 100;
        $history_count     = isset($_POST['advpp_settings']['history_count']) ? min(20, absint(wp_unslash($_POST['advpp_settings']['history_count']))) : 5;
        $block_policy_in   = isset($_POST['advpp_settings']['block_policy']) ? sanitize_key(wp_unslash($_POST['advpp_settings']['block_policy'])) : 'redirect';
        $block_policy      = in_array($block_policy_in, $allowed_policies, true) ? $block_policy_in : 'redirect';
        $meta_rules        = isset($_POST['advpp_settings']['excluded_meta_rules']) ? sanitize_textarea_field(wp_unslash($_POST['advpp_settings']['excluded_meta_rules'])) : '';
        $log_max_entries   = isset($_POST['advpp_settings']['log_max_entries']) ? max(10, min(1000, absint(wp_unslash($_POST['advpp_settings']['log_max_entries'])))) : 100;
        $log_retention_days = isset($_POST['advpp_settings']['log_retention_days']) ? min(3650, absint(wp_unslash($_POST['advpp_settings']['log_retention_days']))) : 30;
        $max_login_attempts = isset($_POST['advpp_settings']['max_login_attempts']) ? min(100, absint(wp_unslash($_POST['advpp_settings']['max_login_attempts']))) : 5;
        $login_lockout_minutes = isset($_POST['advpp_settings']['login_lockout_minutes']) ? max(1, min(1440, absint(wp_unslash($_POST['advpp_settings']['login_lockout_minutes'])))) : 15;
        $login_attempt_window_minutes = isset($_POST['advpp_settings']['login_attempt_window_minutes']) ? max(1, min(1440, absint(wp_unslash($_POST['advpp_settings']['login_attempt_window_minutes'])))) : 15;
        $lockout_email_enabled = isset($_POST['advpp_settings']['lockout_email_enabled']) ? 1 : 0;
        $lockout_email_recipient = isset($_POST['advpp_settings']['lockout_email_recipient'])
            && is_scalar($_POST['advpp_settings']['lockout_email_recipient'])
            ? sanitize_email(wp_unslash($_POST['advpp_settings']['lockout_email_recipient']))
            : '';
        $lockout_email_subject = isset($_POST['advpp_settings']['lockout_email_subject'])
            && is_scalar($_POST['advpp_settings']['lockout_email_subject'])
            ? sanitize_text_field(wp_unslash($_POST['advpp_settings']['lockout_email_subject']))
            : '';
        $lockout_email_body = isset($_POST['advpp_settings']['lockout_email_body'])
            && is_scalar($_POST['advpp_settings']['lockout_email_body'])
            ? sanitize_textarea_field(wp_unslash($_POST['advpp_settings']['lockout_email_body']))
            : '';

        $excluded_roles = [];
        if (isset($_POST['advpp_settings']['excluded_roles']) && is_array($_POST['advpp_settings']['excluded_roles'])) {
            $excluded_roles = array_map('sanitize_key', wp_unslash($_POST['advpp_settings']['excluded_roles']));
        }

        $sanitized = [
            'min_length'          => $min_length,
            'require_uppercase'   => $require_uppercase,
            'require_lowercase'   => $require_lowercase,
            'require_number'      => $require_number,
            'require_symbol'      => $require_symbol,
            'expire_days'         => $expire_days,
            'warning_days'        => $warning_days,
            'warning_email_batch_size' => $warning_email_batch_size,
            'history_count'       => $history_count,
            'block_policy'        => $block_policy,
            'excluded_roles'      => $excluded_roles,
            'excluded_meta_rules' => $meta_rules,
            'log_max_entries'     => $log_max_entries,
            'log_retention_days'  => $log_retention_days,
            'max_login_attempts'  => $max_login_attempts,
            'login_lockout_minutes' => $login_lockout_minutes,
            'login_attempt_window_minutes' => $login_attempt_window_minutes,
            'lockout_email_enabled' => $lockout_email_enabled,
            'lockout_email_recipient' => $lockout_email_recipient,
            'lockout_email_subject' => $lockout_email_subject,
            'lockout_email_body' => $lockout_email_body,
        ];

        if (isset($_POST['advpp_preview_policy'])) {
            $submitted_settings = $sanitized;
            $policy_preview = advpp_preview_policy_impact(advpp_get_settings(), $sanitized);
        } else {
            update_option(ADVPP_OPTION_KEY, $sanitized);
            echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__('Settings saved successfully.', 'advanced-password-policy') . '</p></div>';
        }
    }

    // Feedback messages
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status flag after redirect.
    if (isset($_GET['advpp_msg'])) {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $msg   = sanitize_key(wp_unslash($_GET['advpp_msg']));
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $count = isset($_GET['advpp_count']) ? absint(wp_unslash($_GET['advpp_count'])) : 0;

        $notices = [
            'expired'      => ['type' => 'success', 'text' => __('User password marked as expired.', 'advanced-password-policy')],
            'reset'        => ['type' => 'success', 'text' => __('User password timer has been reset.', 'advanced-password-policy')],
            'log_cleared'  => ['type' => 'success', 'text' => __('Login log cleared.', 'advanced-password-policy')],
            /* translators: %d: number of users updated */
            'bulk_expired' => ['type' => 'success', 'text' => sprintf(__('%d user password(s) marked as expired.', 'advanced-password-policy'), $count)],
            /* translators: %d: number of users updated */
            'bulk_reset'   => ['type' => 'success', 'text' => sprintf(__('Password timer reset for %d user(s).', 'advanced-password-policy'), $count)],
            'login_unlocked' => ['type' => 'success', 'text' => __('Login lockouts cleared for this user.', 'advanced-password-policy')],
            /* translators: %d: number of users unlocked */
            'bulk_login_unlocked' => ['type' => 'success', 'text' => sprintf(__('Login lockouts cleared for %d user(s).', 'advanced-password-policy'), $count)],
            'bulk_none'    => ['type' => 'warning', 'text' => __('Please select an action and at least one user.', 'advanced-password-policy')],
        ];
        if (isset($notices[$msg])) {
            printf(
                '<div class="notice notice-%s is-dismissible"><p>%s</p></div>',
                esc_attr($notices[$msg]['type']),
                esc_html($notices[$msg]['text'])
            );
        }
    }

    ?>
    <div class="wrap">
        <?php advpp_render_admin_header(); ?>
        <h2 class="nav-tab-wrapper">
            <a href="<?php echo esc_url(admin_url('admin.php?page=advpp-settings&tab=settings')); ?>" class="nav-tab <?php echo $active_tab === 'settings' ? 'nav-tab-active' : ''; ?>">
                <?php esc_html_e('Policy Settings', 'advanced-password-policy'); ?>
            </a>
            <a href="<?php echo esc_url(admin_url('admin.php?page=advpp-settings&tab=audit')); ?>" class="nav-tab <?php echo $active_tab === 'audit' ? 'nav-tab-active' : ''; ?>">
                <?php esc_html_e('User Audit', 'advanced-password-policy'); ?>
            </a>
            <a href="<?php echo esc_url(admin_url('admin.php?page=advpp-settings&tab=compliance')); ?>" class="nav-tab <?php echo $active_tab === 'compliance' ? 'nav-tab-active' : ''; ?>">
                <?php esc_html_e('Compliance Report', 'advanced-password-policy'); ?>
            </a>
            <a href="<?php echo esc_url(admin_url('admin.php?page=advpp-settings&tab=log')); ?>" class="nav-tab <?php echo $active_tab === 'log' ? 'nav-tab-active' : ''; ?>">
                <?php esc_html_e('Login Log', 'advanced-password-policy'); ?>
            </a>
        </h2>

        <?php
        if ($active_tab === 'audit') {
            advpp_render_audit_tab();
        } elseif ($active_tab === 'compliance') {
            advpp_render_compliance_tab();
        } elseif ($active_tab === 'log') {
            advpp_render_log_tab();
        } else {
            advpp_render_settings_tab($submitted_settings, $policy_preview);
        }
        ?>
    </div>
    <?php
}

function advpp_render_settings_tab($submitted_settings = null, $policy_preview = null) {
    $s     = is_array($submitted_settings) ? wp_parse_args($submitted_settings, advpp_get_settings()) : advpp_get_settings();
    $roles = wp_roles()->get_names();
    ?>
    <form method="post">
        <?php wp_nonce_field('advpp_settings_save', 'advpp_nonce'); ?>
        <?php if (is_array($policy_preview)) : ?>
            <?php advpp_render_policy_preview($policy_preview); ?>
        <?php endif; ?>
        <table class="form-table" role="presentation">
            <tr class="advpp-settings-section"><th colspan="2"><h2 class="title"><?php esc_html_e('Password Complexity', 'advanced-password-policy'); ?></h2></th></tr>
            <tr>
                <th scope="row"><?php esc_html_e('Min Length', 'advanced-password-policy'); ?></th>
                <td><input type="number" min="6" max="256" name="advpp_settings[min_length]" value="<?php echo esc_attr($s['min_length']); ?>" /></td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e('Complexity Requirements', 'advanced-password-policy'); ?></th>
                <td>
                    <label><input type="checkbox" name="advpp_settings[require_uppercase]" value="1" <?php checked(1, $s['require_uppercase']); ?> /> <?php esc_html_e('Require Uppercase (A-Z)', 'advanced-password-policy'); ?></label><br />
                    <label><input type="checkbox" name="advpp_settings[require_lowercase]" value="1" <?php checked(1, $s['require_lowercase']); ?> /> <?php esc_html_e('Require Lowercase (a-z)', 'advanced-password-policy'); ?></label><br />
                    <label><input type="checkbox" name="advpp_settings[require_number]" value="1" <?php checked(1, $s['require_number']); ?> /> <?php esc_html_e('Require Number (0-9)', 'advanced-password-policy'); ?></label><br />
                    <label><input type="checkbox" name="advpp_settings[require_symbol]" value="1" <?php checked(1, $s['require_symbol']); ?> /> <?php esc_html_e('Require Symbol (!@#$...)', 'advanced-password-policy'); ?></label>
                </td>
            </tr>
            <tr class="advpp-settings-section"><th colspan="2"><h2 class="title"><?php esc_html_e('Expiration and Password History', 'advanced-password-policy'); ?></h2></th></tr>
            <tr>
                <th scope="row"><?php esc_html_e('Password Expire Days', 'advanced-password-policy'); ?></th>
                <td>
                    <input type="number" min="0" name="advpp_settings[expire_days]" value="<?php echo esc_attr($s['expire_days']); ?>" />
                    <p class="description"><?php esc_html_e('Set to 0 to disable password expiration.', 'advanced-password-policy'); ?></p>
                </td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e('Password Warning Days', 'advanced-password-policy'); ?></th>
                <td>
                    <input type="number" min="0" name="advpp_settings[warning_days]" value="<?php echo esc_attr($s['warning_days']); ?>" />
                    <p class="description"><?php esc_html_e('Days before expiration to send daily WP-Cron email reminders.', 'advanced-password-policy'); ?></p>
                </td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e('Reminder Email Batch Size (users)', 'advanced-password-policy'); ?></th>
                <td>
                    <input type="number" min="1" max="1000" name="advpp_settings[warning_email_batch_size]" value="<?php echo esc_attr($s['warning_email_batch_size']); ?>" />
                    <p class="description"><?php esc_html_e('Number of user accounts checked per scheduled run. The default is 100; each following batch is scheduled 10 seconds later.', 'advanced-password-policy'); ?></p>
                    <p class="description" style="color:#b32d2e;font-weight:600;"><?php esc_html_e('High values can increase server load and send many emails in a short time. Keep this value low on shared hosting or sites with limited mail capacity; increase it only when the server can handle the extra work.', 'advanced-password-policy'); ?></p>
                </td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e('Password History Count', 'advanced-password-policy'); ?></th>
                <td><input type="number" min="0" max="20" name="advpp_settings[history_count]" value="<?php echo esc_attr($s['history_count']); ?>" /></td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e('Expiration Blocking Policy', 'advanced-password-policy'); ?></th>
                <td>
                    <select name="advpp_settings[block_policy]">
                        <option value="redirect" <?php selected($s['block_policy'], 'redirect'); ?>><?php esc_html_e('Block login and show password reset link (Recommended)', 'advanced-password-policy'); ?></option>
                        <option value="die" <?php selected($s['block_policy'], 'die'); ?>><?php esc_html_e('Hard Block (wp_die)', 'advanced-password-policy'); ?></option>
                        <option value="notice" <?php selected($s['block_policy'], 'notice'); ?>><?php esc_html_e('Soft Warning (Allow login, show persistent admin notice)', 'advanced-password-policy'); ?></option>
                    </select>
                </td>
            </tr>
            <tr class="advpp-settings-section"><th colspan="2"><h2 class="title"><?php esc_html_e('External Account Exclusions', 'advanced-password-policy'); ?></h2></th></tr>
            <tr>
                <th scope="row"><?php esc_html_e('Excluded User Meta Rules (LDAP / SSO)', 'advanced-password-policy'); ?></th>
                <td>
                    <textarea name="advpp_settings[excluded_meta_rules]" rows="5" cols="50" class="large-text code"><?php echo esc_textarea($s['excluded_meta_rules']); ?></textarea>
                    <p class="description"><?php esc_html_e('One rule per line. Use "meta_key=meta_value" (e.g. authenticated_by=ldap) or just "meta_key" to exclude any user where that meta is not empty.', 'advanced-password-policy'); ?></p>
                </td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e('Excluded Roles', 'advanced-password-policy'); ?></th>
                <td>
                    <?php foreach ($roles as $role_slug => $role_name) : ?>
                        <label style="display:inline-block; margin-right:15px;">
                            <input type="checkbox" name="advpp_settings[excluded_roles][]" value="<?php echo esc_attr($role_slug); ?>" <?php checked(in_array($role_slug, (array) $s['excluded_roles'], true)); ?> />
                            <?php echo esc_html(translate_user_role($role_name)); ?>
                        </label>
                    <?php endforeach; ?>
                </td>
            </tr>
            <tr class="advpp-settings-section"><th colspan="2"><h2 class="title"><?php esc_html_e('Login Audit', 'advanced-password-policy'); ?></h2></th></tr>
            <tr>
                <th scope="row"><?php esc_html_e('Login Log Max Entries', 'advanced-password-policy'); ?></th>
                <td><input type="number" min="10" max="1000" name="advpp_settings[log_max_entries]" value="<?php echo esc_attr($s['log_max_entries']); ?>" /></td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e('Login Log Retention (days)', 'advanced-password-policy'); ?></th>
                <td><input type="number" min="0" max="3650" name="advpp_settings[log_retention_days]" value="<?php echo esc_attr($s['log_retention_days']); ?>" />
                    <p class="description"><?php esc_html_e('Set to 0 to retain entries until the maximum entry count is reached.', 'advanced-password-policy'); ?></p>
                </td>
            </tr>
            <tr class="advpp-settings-section"><th colspan="2"><h2 class="title"><?php esc_html_e('Failed Login Protection', 'advanced-password-policy'); ?></h2></th></tr>
            <tr>
                <th scope="row"><?php esc_html_e('Maximum Failed Login Attempts', 'advanced-password-policy'); ?></th>
                <td><input type="number" min="0" max="100" name="advpp_settings[max_login_attempts]" value="<?php echo esc_attr($s['max_login_attempts']); ?>" />
                    <p class="description"><?php esc_html_e('Failed attempts are counted for each username and source IP over the configured window. Set to 0 to disable lockouts.', 'advanced-password-policy'); ?></p>
                </td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e('Failed Login Attempt Window (minutes)', 'advanced-password-policy'); ?></th>
                <td><input type="number" min="1" max="1440" name="advpp_settings[login_attempt_window_minutes]" value="<?php echo esc_attr($s['login_attempt_window_minutes']); ?>" />
                    <p class="description"><?php esc_html_e('How long failed attempts are counted before the counter expires (1 minute to 24 hours).', 'advanced-password-policy'); ?></p>
                </td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e('Login Lockout Duration (minutes)', 'advanced-password-policy'); ?></th>
                <td><input type="number" min="1" max="1440" name="advpp_settings[login_lockout_minutes]" value="<?php echo esc_attr($s['login_lockout_minutes']); ?>" />
                    <p class="description"><?php esc_html_e('How long the username/IP pair is blocked after reaching the failed-attempt limit (maximum 24 hours).', 'advanced-password-policy'); ?></p>
                </td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e('Lockout Email Notification', 'advanced-password-policy'); ?></th>
                <td>
                    <label>
                        <input type="checkbox" name="advpp_settings[lockout_email_enabled]" value="1" <?php checked(1, $s['lockout_email_enabled']); ?> />
                        <?php esc_html_e('Send an email when a login lockout starts', 'advanced-password-policy'); ?>
                    </label>
                    <p class="description"><?php esc_html_e('The notification is sent immediately when a lockout starts. Email delivery failures are ignored and do not affect the login or the website.', 'advanced-password-policy'); ?></p>
                </td>
            </tr>
            <tr>
                <th scope="row"><label for="advpp-lockout-email-recipient"><?php esc_html_e('Lockout Email Recipient', 'advanced-password-policy'); ?></label></th>
                <td>
                    <input type="email" class="regular-text" id="advpp-lockout-email-recipient" name="advpp_settings[lockout_email_recipient]" value="<?php echo esc_attr($s['lockout_email_recipient']); ?>" />
                    <p class="description"><?php esc_html_e('The address that receives lockout notifications. The default is the WordPress administration email.', 'advanced-password-policy'); ?></p>
                </td>
            </tr>
            <tr>
                <th scope="row"><label for="advpp-lockout-email-subject"><?php esc_html_e('Lockout Email Subject', 'advanced-password-policy'); ?></label></th>
                <td>
                    <input type="text" class="regular-text" id="advpp-lockout-email-subject" name="advpp_settings[lockout_email_subject]" value="<?php echo esc_attr($s['lockout_email_subject']); ?>" />
                </td>
            </tr>
            <tr>
                <th scope="row"><label for="advpp-lockout-email-body"><?php esc_html_e('Lockout Email Body', 'advanced-password-policy'); ?></label></th>
                <td>
                    <textarea id="advpp-lockout-email-body" name="advpp_settings[lockout_email_body]" rows="8" class="large-text code"><?php echo esc_textarea($s['lockout_email_body']); ?></textarea>
                    <p class="description"><?php esc_html_e('Available placeholders: {{ip}}, {{username}}, {{date}}, {{time}}, and {{site_name}}.', 'advanced-password-policy'); ?></p>
                </td>
            </tr>
        </table>
        <p class="submit">
            <?php submit_button(__('Preview Policy Impact', 'advanced-password-policy'), 'secondary', 'advpp_preview_policy', false); ?>
            <?php submit_button(__('Save Settings', 'advanced-password-policy'), 'primary', 'advpp_save_settings', false); ?>
        </p>
    </form>
    <?php
}

/** Render the non-persistent policy impact preview above the settings form. */
function advpp_render_policy_preview($preview) {
    ?>
    <div class="notice notice-info inline">
        <p><strong><?php esc_html_e('Policy preview only: no settings have been saved.', 'advanced-password-policy'); ?></strong></p>
        <p><?php esc_html_e('The preview covers password expiration states, expiration dates, and account exclusions. It cannot evaluate existing passwords against changed complexity rules because plaintext passwords are never available.', 'advanced-password-policy'); ?></p>
        <p>
            <?php
            printf(
                /* translators: %d: number of user accounts affected by the proposed settings */
                esc_html__('%d user account(s) would have a different compliance state or expiration date.', 'advanced-password-policy'),
                absint($preview['changed_count'])
            );
            ?>
            <?php
            printf(
                /* translators: %d: number of user accounts whose compliance status changes */
                esc_html__('%d account(s) would change compliance status.', 'advanced-password-policy'),
                absint($preview['status_changed_count'])
            );
            ?>
        </p>
        <?php if (!empty($preview['examples'])) : ?>
            <p><strong><?php esc_html_e('First affected accounts (up to 20):', 'advanced-password-policy'); ?></strong></p>
            <ul>
                <?php foreach ($preview['examples'] as $example) : ?>
                    <li>
                        <strong><?php echo esc_html($example['login']); ?></strong>:
                        <?php echo esc_html(advpp_compliance_status_label($example['before']['status'])); ?>
                        &rarr;
                        <?php echo esc_html(advpp_compliance_status_label($example['after']['status'])); ?>
                        <?php if ($example['before']['expires_at'] !== $example['after']['expires_at']) : ?>
                            (<?php esc_html_e('expiration', 'advanced-password-policy'); ?>:
                            <?php echo esc_html($example['before']['expires_at'] ? wp_date(get_option('date_format'), $example['before']['expires_at']) : __('not scheduled', 'advanced-password-policy')); ?>
                            &rarr;
                            <?php echo esc_html($example['after']['expires_at'] ? wp_date(get_option('date_format'), $example['after']['expires_at']) : __('not scheduled', 'advanced-password-policy')); ?>)
                        <?php endif; ?>
                    </li>
                <?php endforeach; ?>
            </ul>
        <?php else : ?>
            <p><?php esc_html_e('The proposed settings do not change any user compliance status or expiration date.', 'advanced-password-policy'); ?></p>
        <?php endif; ?>
    </div>
    <?php
}

/** Render account counts, a filterable compliance list, and a CSV export link. */
function advpp_render_compliance_tab() {
    $allowed_statuses = ['all', 'compliant', 'expiring', 'expired', 'not_initialized', 'excluded', 'disabled'];
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status filter.
    $status_filter = isset($_GET['compliance_status']) ? sanitize_key(wp_unslash($_GET['compliance_status'])) : 'all';
    if (!in_array($status_filter, $allowed_statuses, true)) {
        $status_filter = 'all';
    }
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only pagination parameter.
    $page = isset($_GET['paged']) ? max(1, absint(wp_unslash($_GET['paged']))) : 1;
    $per_page = max(1, min(100, (int) apply_filters('advpp_compliance_users_per_page', 20)));
    $settings = advpp_get_settings();
    $report = advpp_get_compliance_report($settings, $status_filter, $page, $per_page);
    $total_pages = max(1, (int) ceil($report['matching_count'] / $per_page));
    $export_url = wp_nonce_url(
        add_query_arg([
            'page' => 'advpp-settings',
            'tab' => 'compliance',
            'advpp_export_compliance' => 1,
            'compliance_status' => $status_filter,
        ], admin_url('admin.php')),
        'advpp_export_compliance'
    );
    $status_options = [
        'all' => __('All statuses', 'advanced-password-policy'),
        'compliant' => advpp_compliance_status_label('compliant'),
        'expiring' => advpp_compliance_status_label('expiring'),
        'expired' => advpp_compliance_status_label('expired'),
        'not_initialized' => advpp_compliance_status_label('not_initialized'),
        'excluded' => advpp_compliance_status_label('excluded'),
        'disabled' => advpp_compliance_status_label('disabled'),
    ];
    ?>
    <p><?php esc_html_e('Current password expiration compliance across WordPress accounts. These states cover expiration and exclusions only; the report cannot verify existing passwords against complexity or password-history rules. The report scans users in batches and applies the active role and user-meta exclusion rules.', 'advanced-password-policy'); ?></p>
    <p><a class="button button-secondary" href="<?php echo esc_url($export_url); ?>"><?php esc_html_e('Export CSV', 'advanced-password-policy'); ?></a></p>

    <div class="advpp-compliance-summary" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,280px),1fr));gap:16px;margin:20px 0;">
        <?php foreach ($status_options as $status => $label) :
            if ($status === 'all') {
                continue;
            }
            $filter_url = add_query_arg(['page' => 'advpp-settings', 'tab' => 'compliance', 'compliance_status' => $status], admin_url('admin.php'));
        ?>
            <a href="<?php echo esc_url($filter_url); ?>" class="postbox" style="box-sizing:border-box;display:flex;flex-direction:column;min-height:145px;margin:0;padding:16px 18px;text-decoration:none;">
                <strong style="font-size:14px;line-height:1.4;"><?php echo esc_html($label); ?></strong>
                <span style="display:block;font-size:26px;line-height:1.2;margin:8px 0 10px;"><?php echo esc_html(number_format_i18n($report['counts'][$status])); ?></span>
                <span style="display:block;color:#50575e;font-size:13px;line-height:1.5;margin-top:auto;"><?php echo esc_html(advpp_compliance_status_description($status, $settings)); ?></span>
            </a>
        <?php endforeach; ?>
    </div>

    <form method="get" style="margin:12px 0;">
        <input type="hidden" name="page" value="advpp-settings" />
        <input type="hidden" name="tab" value="compliance" />
        <label for="advpp-compliance-status"><?php esc_html_e('Filter by status:', 'advanced-password-policy'); ?></label>
        <select id="advpp-compliance-status" name="compliance_status">
            <?php foreach ($status_options as $status => $label) : ?>
                <option value="<?php echo esc_attr($status); ?>" <?php selected($status_filter, $status); ?>><?php echo esc_html($label); ?></option>
            <?php endforeach; ?>
        </select>
        <?php submit_button(__('Filter', 'advanced-password-policy'), 'secondary', '', false); ?>
    </form>

    <div class="tablenav top">
        <?php advpp_render_wp_pagination($report['matching_count'], $page, $total_pages); ?>
        <br class="clear" />
    </div>

    <table class="widefat striped">
        <thead><tr>
            <th><?php esc_html_e('Username', 'advanced-password-policy'); ?></th>
            <th><?php esc_html_e('Email', 'advanced-password-policy'); ?></th>
            <th><?php esc_html_e('Roles', 'advanced-password-policy'); ?></th>
            <th><?php esc_html_e('Compliance', 'advanced-password-policy'); ?></th>
            <th><?php esc_html_e('Days Remaining', 'advanced-password-policy'); ?></th>
            <th><?php esc_html_e('Expiration Date', 'advanced-password-policy'); ?></th>
        </tr></thead>
        <tbody>
            <?php if (empty($report['rows'])) : ?>
                <tr><td colspan="6"><?php esc_html_e('No accounts match this status.', 'advanced-password-policy'); ?></td></tr>
            <?php else : ?>
                <?php foreach ($report['rows'] as $row) :
                    $user = $row['user'];
                    $state = $row['state'];
                ?>
                    <tr>
                        <td><strong><?php echo esc_html($user->user_login); ?></strong></td>
                        <td><?php echo esc_html($user->user_email); ?></td>
                        <td><?php echo esc_html(implode(', ', (array) $user->roles)); ?></td>
                        <td><?php echo esc_html(advpp_compliance_status_label($state['status'])); ?></td>
                        <td><?php echo $state['days_left'] === null ? '&mdash;' : esc_html((string) $state['days_left']); ?></td>
                        <td><?php echo $state['expires_at'] ? esc_html(wp_date(get_option('date_format'), $state['expires_at'])) : '&mdash;'; ?></td>
                    </tr>
                <?php endforeach; ?>
            <?php endif; ?>
        </tbody>
    </table>

    <div class="tablenav bottom">
        <?php advpp_render_wp_pagination($report['matching_count'], $page, $total_pages, 'bottom'); ?>
        <br class="clear" />
    </div>
    <?php
}

/**
 * Render native WordPress admin pagination controls.
 *
 * @param int    $total_items Total number of items.
 * @param int    $paged       Current page number.
 * @param int    $total_pages Total number of pages.
 * @param string $which       Position: 'top' (with input) or 'bottom' (plain text).
 */
function advpp_render_wp_pagination($total_items, $paged, $total_pages, $which = 'top') {
    $one_page_class = ($total_pages <= 1) ? ' one-page' : '';
    $base_url       = remove_query_arg(['advpp_msg', 'advpp_count']);
    ?>
    <div class="tablenav-pages<?php echo esc_attr($one_page_class); ?>">
        <span class="displaying-num">
            <?php
            /* translators: %s: total number of users */
            echo esc_html(sprintf(_n('%s user', '%s users', $total_items, 'advanced-password-policy'), number_format_i18n($total_items)));
            ?>
        </span>

        <?php if ($total_pages > 1) : ?>
            <span class="pagination-links">
                <?php if ($paged <= 1) : ?>
                    <span class="tablenav-pages-navspan button disabled" aria-hidden="true">&laquo;</span>
                    <span class="tablenav-pages-navspan button disabled" aria-hidden="true">&lsaquo;</span>
                <?php else : ?>
                    <a class="first-page button" href="<?php echo esc_url(add_query_arg('paged', 1, $base_url)); ?>">
                        <span class="screen-reader-text"><?php esc_html_e('First page', 'advanced-password-policy'); ?></span>
                        <span aria-hidden="true">&laquo;</span>
                    </a>
                    <a class="prev-page button" href="<?php echo esc_url(add_query_arg('paged', max(1, $paged - 1), $base_url)); ?>">
                        <span class="screen-reader-text"><?php esc_html_e('Previous page', 'advanced-password-policy'); ?></span>
                        <span aria-hidden="true">&lsaquo;</span>
                    </a>
                <?php endif; ?>

                <span class="paging-input">
                    <?php if ($which === 'top') : ?>
                        <label for="current-page-selector" class="screen-reader-text"><?php esc_html_e('Current Page', 'advanced-password-policy'); ?></label>
                        <input
                            class="current-page"
                            id="current-page-selector"
                            type="text"
                            name="advpp_paged"
                            value="<?php echo esc_attr($paged); ?>"
                            size="<?php echo esc_attr(strlen((string) $total_pages)); ?>"
                            data-total-pages="<?php echo esc_attr($total_pages); ?>"
                            data-base-url="<?php echo esc_url(remove_query_arg('paged', $base_url)); ?>"
                            aria-describedby="table-paging"
                        />
                        <span class="tablenav-paging-text">
                            <?php
                            printf(
                                /* translators: %s: total pages */
                                esc_html__(' of %s', 'advanced-password-policy'),
                                '<span class="total-pages">' . esc_html(number_format_i18n($total_pages)) . '</span>'
                            );
                            ?>
                        </span>
                    <?php else : ?>
                        <span class="tablenav-paging-text">
                            <?php
                            printf(
                                /* translators: 1: current page, 2: total pages */
                                esc_html__('%1$s of %2$s', 'advanced-password-policy'),
                                esc_html(number_format_i18n($paged)),
                                '<span class="total-pages">' . esc_html(number_format_i18n($total_pages)) . '</span>'
                            );
                            ?>
                        </span>
                    <?php endif; ?>
                </span>

                <?php if ($paged >= $total_pages) : ?>
                    <span class="tablenav-pages-navspan button disabled" aria-hidden="true">&rsaquo;</span>
                    <span class="tablenav-pages-navspan button disabled" aria-hidden="true">&raquo;</span>
                <?php else : ?>
                    <a class="next-page button" href="<?php echo esc_url(add_query_arg('paged', min($total_pages, $paged + 1), $base_url)); ?>">
                        <span class="screen-reader-text"><?php esc_html_e('Next page', 'advanced-password-policy'); ?></span>
                        <span aria-hidden="true">&rsaquo;</span>
                    </a>
                    <a class="last-page button" href="<?php echo esc_url(add_query_arg('paged', $total_pages, $base_url)); ?>">
                        <span class="screen-reader-text"><?php esc_html_e('Last page', 'advanced-password-policy'); ?></span>
                        <span aria-hidden="true">&raquo;</span>
                    </a>
                <?php endif; ?>
            </span>
        <?php endif; ?>
    </div>
    <?php
}

function advpp_render_audit_tab() {
    $per_page = max(1, min(100, (int) apply_filters('advpp_audit_users_per_page', 20)));
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only pagination parameter.
    $paged    = isset($_GET['paged']) ? max(1, absint(wp_unslash($_GET['paged']))) : 1;

    $user_query = new WP_User_Query([
        'orderby'     => 'login',
        'order'       => 'ASC',
        'number'      => $per_page,
        'paged'       => $paged,
        'count_total' => true,
    ]);

    $users       = $user_query->get_results();
    $total_users = (int) $user_query->get_total();
    $total_pages = (int) ceil($total_users / $per_page);
    $s           = advpp_get_settings();
    $now         = time();
    ?>
    <p><?php esc_html_e('Overview of user password compliance, exclusion status, and last recorded login.', 'advanced-password-policy'); ?></p>

    <form method="post">
        <?php wp_nonce_field('advpp_bulk_user_action', 'advpp_bulk_nonce'); ?>

        <div class="tablenav top">
            <div class="alignleft actions bulkactions">
                <label for="bulk-action-selector-top" class="screen-reader-text"><?php esc_html_e('Select bulk action', 'advanced-password-policy'); ?></label>
                <select name="advpp_bulk_action" id="bulk-action-selector-top">
                    <option value=""><?php esc_html_e('Bulk actions', 'advanced-password-policy'); ?></option>
                    <option value="force_expire"><?php esc_html_e('Force Expire', 'advanced-password-policy'); ?></option>
                    <option value="reset_timer"><?php esc_html_e('Reset Timer', 'advanced-password-policy'); ?></option>
                    <option value="unlock_login"><?php esc_html_e('Unlock Login', 'advanced-password-policy'); ?></option>
                </select>
                <button type="submit" name="advpp_bulk_apply" value="1" class="button action"><?php esc_html_e('Apply', 'advanced-password-policy'); ?></button>
            </div>
            <?php advpp_render_wp_pagination($total_users, $paged, $total_pages); ?>
            <br class="clear" />
        </div>

        <table class="widefat fixed striped">
            <thead>
                <tr>
                    <td id="cb" class="manage-column column-cb check-column">
                        <input id="cb-select-all-1" type="checkbox" />
                    </td>
                    <th><?php esc_html_e('User', 'advanced-password-policy'); ?></th>
                    <th><?php esc_html_e('Role', 'advanced-password-policy'); ?></th>
                    <th><?php esc_html_e('Policy Status', 'advanced-password-policy'); ?></th>
                    <th><?php esc_html_e('Login Lockout', 'advanced-password-policy'); ?></th>
                    <th><?php esc_html_e('Last Login & IP', 'advanced-password-policy'); ?></th>
                    <th><?php esc_html_e('Actions', 'advanced-password-policy'); ?></th>
                </tr>
            </thead>
            <tbody>
                <?php if (empty($users)) : ?>
                    <tr><td colspan="7"><?php esc_html_e('No users found.', 'advanced-password-policy'); ?></td></tr>
                <?php else : ?>
                    <?php foreach ($users as $user) :
                        $excluded    = advpp_is_user_excluded($user->ID);
                        $last_change = (int) get_user_meta($user->ID, ADVPP_META_LAST_CHANGED, true);
                        $last_login  = (int) get_user_meta($user->ID, ADVPP_META_LAST_LOGIN, true);
                        $last_ip     = (string) get_user_meta($user->ID, ADVPP_META_LAST_LOGIN_IP, true);
                        $active_login_lockouts = advpp_get_active_login_lockouts($user->ID);
                        $login_lockout_count = count($active_login_lockouts);
                        $login_lockout_status = '<span style="color:#00a32a;">' . esc_html__('Not blocked', 'advanced-password-policy') . '</span>';
                        if ($login_lockout_count > 0) {
                            $latest_lock_expiry = max(array_map(static function ($record) {
                                return absint($record['expires'] ?? 0);
                            }, $active_login_lockouts));
                            $minutes_remaining = max(1, (int) ceil(($latest_lock_expiry - time()) / MINUTE_IN_SECONDS));
                            /* translators: 1: number of blocked sources, 2: minutes remaining. */
                            $lockout_status_text = _n(
                                'Blocked from %1$d source (about %2$d min)',
                                'Blocked from %1$d sources (about %2$d min)',
                                $login_lockout_count,
                                'advanced-password-policy'
                            );
                            $login_lockout_status = '<span style="color:#d63638;font-weight:600;">'
                                . esc_html(sprintf($lockout_status_text, $login_lockout_count, $minutes_remaining))
                                . '</span>';
                        }

                        if ($excluded) {
                            $status_html = '<span style="color:#2271b1;font-weight:600;">' . esc_html__('Excluded (LDAP/Role)', 'advanced-password-policy') . '</span>';
                        } elseif ($s['expire_days'] === 0) {
                            $status_html = esc_html__('Expiration Disabled', 'advanced-password-policy');
                        } elseif (!$last_change) {
                            $status_html = '<span style="color:#dba617;">' . esc_html__('Not initialized', 'advanced-password-policy') . '</span>';
                        } else {
                            $age_days  = ($now - $last_change) / DAY_IN_SECONDS;
                            $days_left = (int) ceil($s['expire_days'] - $age_days);
                            if ($days_left <= 0) {
                                $status_html = '<span style="color:#d63638;font-weight:600;">' . esc_html__('Expired', 'advanced-password-policy') . '</span>';
                            } elseif ($days_left <= $s['warning_days']) {
                                /* translators: %d: days remaining */
                                $status_html = '<span style="color:#dba617;font-weight:600;">' . esc_html(sprintf(__('Expiring in %d day(s)', 'advanced-password-policy'), $days_left)) . '</span>';
                            } else {
                                /* translators: %d: days remaining */
                                $status_html = '<span style="color:#00a32a;">' . esc_html(sprintf(__('Valid (%d days left)', 'advanced-password-policy'), $days_left)) . '</span>';
                            }
                        }

                        $expire_url = wp_nonce_url(
                            add_query_arg(['page' => 'advpp-settings', 'tab' => 'audit', 'paged' => $paged, 'advpp_action' => 'force_expire', 'user_id' => $user->ID], admin_url('admin.php')),
                            'advpp_user_action_' . $user->ID
                        );
                        $reset_url = wp_nonce_url(
                            add_query_arg(['page' => 'advpp-settings', 'tab' => 'audit', 'paged' => $paged, 'advpp_action' => 'reset_timer', 'user_id' => $user->ID], admin_url('admin.php')),
                            'advpp_user_action_' . $user->ID
                        );
                        $unlock_url = wp_nonce_url(
                            add_query_arg(['page' => 'advpp-settings', 'tab' => 'audit', 'paged' => $paged, 'advpp_action' => 'unlock_login', 'user_id' => $user->ID], admin_url('admin.php')),
                            'advpp_user_action_' . $user->ID
                        );
                    ?>
                    <tr>
                        <th scope="row" class="check-column">
                            <?php if (!$excluded || $login_lockout_count > 0) : ?>
                                <input type="checkbox" name="advpp_user_ids[]" value="<?php echo esc_attr($user->ID); ?>" />
                            <?php endif; ?>
                        </th>
                        <td><strong><?php echo esc_html($user->user_login); ?></strong><br><small><?php echo esc_html($user->user_email); ?></small></td>
                        <td><?php echo esc_html(implode(', ', $user->roles)); ?></td>
                        <td><?php echo wp_kses_post($status_html); ?></td>
                        <td><?php echo wp_kses_post($login_lockout_status); ?></td>
                        <td>
                            <?php if ($last_login) : ?>
                                <?php echo esc_html(wp_date(get_option('date_format') . ' ' . get_option('time_format'), $last_login)); ?>
                                <br><small>IP: <?php echo esc_html($last_ip); ?></small>
                            <?php else : ?>
                                <em><?php esc_html_e('No record yet', 'advanced-password-policy'); ?></em>
                            <?php endif; ?>
                        </td>
                        <td>
                            <?php if (!$excluded) : ?>
                                <a href="<?php echo esc_url($expire_url); ?>" class="button button-small"><?php esc_html_e('Force Expire', 'advanced-password-policy'); ?></a>
                                <a href="<?php echo esc_url($reset_url); ?>" class="button button-small"><?php esc_html_e('Reset Timer', 'advanced-password-policy'); ?></a>
                            <?php endif; ?>
                            <?php if ($login_lockout_count > 0) : ?>
                                <a href="<?php echo esc_url($unlock_url); ?>" class="button button-small"><?php esc_html_e('Unlock Login', 'advanced-password-policy'); ?></a>
                            <?php elseif ($excluded) : ?>
                                —
                            <?php endif; ?>
                        </td>
                    </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>

        <div class="tablenav bottom">
            <?php advpp_render_wp_pagination($total_users, $paged, $total_pages, 'bottom'); ?>
            <br class="clear" />
        </div>
    </form>
    <?php
}

function advpp_render_log_tab() {
    $logs = get_option(ADVPP_LOG_OPTION_KEY, []);
    if (!is_array($logs)) {
        $logs = [];
    }
    $retention_days = absint(advpp_get_settings()['log_retention_days']);
    if ($retention_days > 0) {
        $cutoff = time() - ($retention_days * DAY_IN_SECONDS);
        $logs = array_values(array_filter($logs, static function ($item) use ($cutoff) {
            return is_array($item) && isset($item['time']) && (int) $item['time'] >= $cutoff;
        }));
        update_option(ADVPP_LOG_OPTION_KEY, $logs, false);
    }
    ?>
    <form method="post" style="margin:15px 0;">
        <?php wp_nonce_field('advpp_clear_log_nonce'); ?>
        <button type="submit" name="advpp_clear_log" value="1" class="button"><?php esc_html_e('Clear Login Log', 'advanced-password-policy'); ?></button>
    </form>
    <table class="widefat fixed striped">
        <thead>
            <tr>
                <th><?php esc_html_e('Date & Time', 'advanced-password-policy'); ?></th>
                <th><?php esc_html_e('Username', 'advanced-password-policy'); ?></th>
                <th><?php esc_html_e('Status', 'advanced-password-policy'); ?></th>
                <th><?php esc_html_e('Reason', 'advanced-password-policy'); ?></th>
                <th><?php esc_html_e('IP Address', 'advanced-password-policy'); ?></th>
                <th><?php esc_html_e('Account Type', 'advanced-password-policy'); ?></th>
            </tr>
        </thead>
        <tbody>
            <?php if (empty($logs)) : ?>
                <tr><td colspan="6"><?php esc_html_e('No login events recorded yet.', 'advanced-password-policy'); ?></td></tr>
            <?php else : ?>
                <?php foreach ($logs as $entry) :
                    $status = $entry['status'] ?? 'success';
                    $is_failed = ($status === 'failed');

                    if ($status === 'locked') {
                        $status_badge = '<span style="color:#d63638;font-weight:600;">' . esc_html__('Account Locked', 'advanced-password-policy') . '</span>';
                    } elseif ($is_failed) {
                        $status_badge = '<span style="color:#d63638;font-weight:600;">' . esc_html__('Failed', 'advanced-password-policy') . '</span>';
                    } else {
                        $status_badge = '<span style="color:#00a32a;font-weight:600;">' . esc_html__('Success', 'advanced-password-policy') . '</span>';
                    }

                    $account_type = isset($entry['excluded'])
                        ? ($entry['excluded'] ? __('Excluded (LDAP/Role)', 'advanced-password-policy') : __('Local WordPress', 'advanced-password-policy'))
                        : __('Unknown', 'advanced-password-policy');
                ?>
                    <tr>
                        <td><?php echo esc_html(wp_date(get_option('date_format') . ' ' . get_option('time_format'), (int) ($entry['time'] ?? 0))); ?></td>
                        <td><strong><?php echo esc_html($entry['user_login'] ?? ''); ?></strong></td>
                        <td><?php echo wp_kses_post($status_badge); ?></td>
                        <td><code><?php echo esc_html(!empty($entry['reason']) ? $entry['reason'] : '—'); ?></code></td>
                        <td><?php echo esc_html($entry['ip'] ?? ''); ?></td>
                        <td><?php echo esc_html($account_type); ?></td>
                    </tr>
                <?php endforeach; ?>
            <?php endif; ?>
        </tbody>
    </table>
    <?php
}

// =========================================================================
// 4. PASSWORD COMPLEXITY, HISTORY & ENQUEUED REAL-TIME JS VALIDATION
// =========================================================================

function advpp_validate_password_complexity($errors, $update, $user = null) {
    if ($user === null && $update instanceof WP_User) {
        $user = $update;
    }

    if (!empty($user->ID) && advpp_is_user_excluded($user->ID)) {
        return;
    }

    // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Core verifies nonce before firing these hooks; passwords must not be altered by sanitize_text_field().
    $password = isset($_POST['pass1']) ? (string) wp_unslash($_POST['pass1']) : '';
    if ($password === '') {
        return;
    }

    $s = advpp_get_settings();

    $pattern = '/^';
    if ($s['require_lowercase']) {
        $pattern .= '(?=.*[a-z])';
    }
    if ($s['require_uppercase']) {
        $pattern .= '(?=.*[A-Z])';
    }
    if ($s['require_number']) {
        $pattern .= '(?=.*\d)';
    }
    if ($s['require_symbol']) {
        $pattern .= '(?=.*[\W_])';
    }
    $pattern .= '.{' . absint($s['min_length']) . ',}$/';

    $password_matches_policy = preg_match($pattern, $password);
    if ($password_matches_policy !== 1) {
        $errors->add(
            'weak_password',
            sprintf(
                /* translators: %d: minimum password length */
                __('Password must be at least %d characters and meet all complexity requirements.', 'advanced-password-policy'),
                absint($s['min_length'])
            )
        );
    }

    if (!empty($user->ID) && $s['history_count'] > 0) {
        $history = get_user_meta($user->ID, ADVPP_META_HISTORY, true);
        if (is_array($history)) {
            foreach ($history as $old_hash) {
                if (wp_check_password($password, $old_hash, $user->ID)) {
                    $errors->add('password_history', __('You cannot reuse a recently used password.', 'advanced-password-policy'));
                    break;
                }
            }
        }
    }
}
add_action('user_profile_update_errors', 'advpp_validate_password_complexity', 10, 3);
add_action('validate_password_reset', 'advpp_validate_password_complexity', 10, 2);

function advpp_store_password_history($user_id, $plain_password) {
    if (advpp_is_user_excluded($user_id) || $plain_password === '') {
        return;
    }

    $s       = advpp_get_settings();
    if ($s['history_count'] <= 0) {
        delete_user_meta($user_id, ADVPP_META_HISTORY);
        update_user_meta($user_id, ADVPP_META_LAST_CHANGED, time());
        delete_user_meta($user_id, ADVPP_META_WARNING_SENT);
        return;
    }
    $history = get_user_meta($user_id, ADVPP_META_HISTORY, true);
    if (!is_array($history)) {
        $history = [];
    }

    $history[] = wp_hash_password($plain_password);
    if (count($history) > $s['history_count']) {
        $history = array_slice($history, -$s['history_count']);
    }

    update_user_meta($user_id, ADVPP_META_HISTORY, $history);
    update_user_meta($user_id, ADVPP_META_LAST_CHANGED, time());
    delete_user_meta($user_id, ADVPP_META_WARNING_SENT);
}

add_action('profile_update', function ($user_id) {
    // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Core verifies nonce before profile_update; passwords must remain raw.
    if (!empty($_POST['pass1'])) {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        advpp_store_password_history($user_id, (string) wp_unslash($_POST['pass1']));
    }
}, 10, 1);

add_action('password_reset', function ($user, $new_pass) {
    advpp_store_password_history($user->ID, $new_pass);
}, 10, 2);

/**
 * Enqueue real-time JavaScript password checklist properly via wp_add_inline_script().
 */
function advpp_enqueue_realtime_js_validator() {
    $s          = advpp_get_settings();
    $min_length = absint($s['min_length']);

    $config = [
        'rules'  => [
            'minLength' => $min_length,
            'upper'     => (bool) $s['require_uppercase'],
            'lower'     => (bool) $s['require_lowercase'],
            'number'    => (bool) $s['require_number'],
            'symbol'    => (bool) $s['require_symbol'],
        ],
        'labels' => [
            /* translators: %d: minimum password length */
            'len'    => sprintf(__('At least %d characters', 'advanced-password-policy'), $min_length),
            'upper'  => __('At least 1 uppercase letter (A-Z)', 'advanced-password-policy'),
            'lower'  => __('At least 1 lowercase letter (a-z)', 'advanced-password-policy'),
            'number' => __('At least 1 number (0-9)', 'advanced-password-policy'),
            'symbol' => __('At least 1 symbol (!@#$...)', 'advanced-password-policy'),
        ],
    ];

    wp_register_script('advpp-password-validator', false, ['jquery'], ADVPP_VERSION, true);
    wp_enqueue_script('advpp-password-validator');

    $inline_js = '
    (function() {
        const cfg = ' . wp_json_encode($config) . ';
        const passInput = document.getElementById("pass1");
        if (!passInput || !cfg) return;

        const box = document.createElement("ul");
        box.id = "advpp-live-checklist";
        box.style.cssText = "list-style:none;margin:8px 0 0;padding:10px 12px;background:#f6f7f7;border:1px solid #dcdcde;font-size:12px;max-width:320px;";

        const checks = [
            { id: "len",    active: true,             label: cfg.labels.len,    test: v => v.length >= cfg.rules.minLength },
            { id: "upper",  active: cfg.rules.upper,  label: cfg.labels.upper,  test: v => /[A-Z]/.test(v) },
            { id: "lower",  active: cfg.rules.lower,  label: cfg.labels.lower,  test: v => /[a-z]/.test(v) },
            { id: "number", active: cfg.rules.number, label: cfg.labels.number, test: v => /\d/.test(v) },
            { id: "symbol", active: cfg.rules.symbol, label: cfg.labels.symbol, test: v => /[\W_]/.test(v) }
        ].filter(c => c.active);

        checks.forEach(c => {
            const li = document.createElement("li");
            li.id = "advpp-chk-" + c.id;
            li.style.margin = "3px 0";
            li.textContent = "? " + c.label;
            box.appendChild(li);
        });

        passInput.parentNode.appendChild(box);

        function evaluate() {
            const val = passInput.value || "";
            checks.forEach(c => {
                const li = document.getElementById("advpp-chk-" + c.id);
                if (!li) return;
                if (val.length === 0) {
                    li.style.color = "#50575e";
                    li.textContent = "? " + c.label;
                } else if (c.test(val)) {
                    li.style.color = "#00a32a";
                    li.textContent = "? " + c.label;
                } else {
                    li.style.color = "#d63638";
                    li.textContent = "? " + c.label;
                }
            });
        }

        passInput.addEventListener("input", evaluate);
        passInput.addEventListener("change", evaluate);
        passInput.addEventListener("keyup", evaluate);

        if (window.jQuery) {
            window.jQuery(passInput).on("pwupdate input change keyup", evaluate);
        }

        document.addEventListener("click", function(e) {
            if (e.target && e.target.closest(".wp-generate-pw")) {
                setTimeout(evaluate, 50);
            }
        });

        evaluate();
        window.addEventListener("load", function() {
            setTimeout(evaluate, 100);
        });
    })();';

    wp_add_inline_script('advpp-password-validator', $inline_js);
}

add_action('admin_enqueue_scripts', function ($hook_suffix) {
    if (in_array($hook_suffix, ['profile.php', 'user-edit.php'], true)) {
        advpp_enqueue_realtime_js_validator();
    }
});

add_action('login_enqueue_scripts', function () {
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only login screen action check.
    $action = isset($_GET['action']) ? sanitize_key(wp_unslash($_GET['action'])) : '';
    if (in_array($action, ['rp', 'resetpass'], true)) {
        advpp_enqueue_realtime_js_validator();
    }
});

// =========================================================================
// 5. LOGIN LOG, EXPIRATION ENFORCEMENT & DAILY WP-CRON
// =========================================================================

/**
 * Appends a login event (success or failed) to the login log option.
 *
 * @param array $entry Log entry data.
 */
function advpp_append_login_log($entry) {
    $s    = advpp_get_settings();
    $logs = get_option(ADVPP_LOG_OPTION_KEY, []);
    if (!is_array($logs)) {
        $logs = [];
    }

    $retention_days = absint($s['log_retention_days'] ?? 30);
    if ($retention_days > 0) {
        $cutoff = time() - ($retention_days * DAY_IN_SECONDS);
        $logs = array_values(array_filter($logs, static function ($item) use ($cutoff) {
            return is_array($item) && isset($item['time']) && (int) $item['time'] >= $cutoff;
        }));
    }
    array_unshift($logs, $entry);
    $logs = array_slice($logs, 0, absint($s['log_max_entries']));
    update_option(ADVPP_LOG_OPTION_KEY, $logs, false);
}

/** Enforce expiration before WordPress issues an authentication cookie. */
add_filter('wp_authenticate_user', function ($user, $password) {
    if (is_wp_error($user) || !($user instanceof WP_User) || advpp_is_user_excluded($user->ID)) {
        return $user;
    }

    $settings = advpp_get_settings();
    if ((int) $settings['expire_days'] <= 0) {
        return $user;
    }

    $last_changed = (int) get_user_meta($user->ID, ADVPP_META_LAST_CHANGED, true);
    if ($last_changed === 0) {
        update_user_meta($user->ID, ADVPP_META_LAST_CHANGED, time());
        return $user;
    }

    if ((time() - $last_changed) < ((int) $settings['expire_days'] * DAY_IN_SECONDS)) {
        return $user;
    }

    do_action('advpp_user_password_expired', $user, $settings['block_policy']);
    if ($settings['block_policy'] === 'notice') {
        return $user;
    }
    if ($settings['block_policy'] === 'die') {
        wp_die(
            esc_html__('Your password has expired. Use the password reset link to choose a new password.', 'advanced-password-policy'),
            esc_html__('Password Expired', 'advanced-password-policy'),
            ['back_link' => true]
        );
    }

    return new WP_Error(
        'advpp_password_expired',
        __('Your password has expired. Use the password reset link to choose a new password.', 'advanced-password-policy')
    );
}, 99, 2);

add_filter('login_errors', function ($errors) {
    $expired_message = __('Your password has expired. Use the password reset link to choose a new password.', 'advanced-password-policy');
    if (strpos((string) $errors, $expired_message) !== false) {
        $errors = esc_html($expired_message) . ' <a href="' . esc_url(wp_lostpassword_url()) . '">' . esc_html__('Reset your password', 'advanced-password-policy') . '</a>.';
    }
    global $advpp_login_attempt_feedback;
    if (!empty($advpp_login_attempt_feedback)) {
        $errors .= '<br><span class="advpp-login-attempt-feedback">' . esc_html($advpp_login_attempt_feedback) . '</span>';
    }
    return $errors;
});


/**
 * Record successful logins after authentication has passed expiration checks.
 */
add_action('wp_login', function ($user_login, $user) {
    $now      = time();
    $ip       = advpp_get_client_ip();
    $excluded = advpp_is_user_excluded($user->ID);
    delete_transient(advpp_login_attempt_key('advpp_login_attempt_', $user_login, $ip));
    delete_transient(advpp_login_attempt_key('advpp_login_lock_', $user_login, $ip));
    delete_transient(advpp_login_attempt_key('advpp_login_attempt_', $user->user_email, $ip));
    delete_transient(advpp_login_attempt_key('advpp_login_lock_', $user->user_email, $ip));

    // 1. Record Successful Login
    update_user_meta($user->ID, ADVPP_META_LAST_LOGIN, $now);
    update_user_meta($user->ID, ADVPP_META_LAST_LOGIN_IP, $ip);

    advpp_append_login_log([
        'time'       => $now,
        'user_id'    => $user->ID,
        'user_login' => sanitize_text_field($user_login),
        'status'     => 'success',
        'reason'     => '',
        'ip'         => $ip,
        'excluded'   => $excluded ? 1 : 0,
    ]);

}, 10, 2);

/**
 * Record failed login attempts (WP 5.4+ passes WP_Error as 2nd parameter).
 */
add_action('wp_login_failed', function ($username, $error = null) {
    $attempt_username = is_scalar($username) ? (string) $username : '';
    $clean_user = sanitize_text_field($attempt_username);
    $reason     = ($error instanceof WP_Error && $error->get_error_code())
        ? sanitize_key($error->get_error_code())
        : 'authentication_failed';

    $credential_error_codes = ['incorrect_password', 'invalid_username', 'invalid_email'];
    $error_codes = $error instanceof WP_Error ? $error->get_error_codes() : [];
    $settings = advpp_get_settings();
    global $advpp_login_attempt_feedback;
    $login_lockout_started = false;
    $active_lockout_minutes = $settings['max_login_attempts'] > 0
        ? advpp_login_lockout_remaining($attempt_username)
        : 0;
    if ($active_lockout_minutes > 0) {
        // Some authentication providers replace the authenticate error before this hook runs.
        // Keep audit output and the login form aligned with the actual active lockout.
        $reason = 'advpp_login_locked';
        $advpp_login_attempt_feedback = sprintf(
            /* translators: %d: minutes remaining in the login lockout */
            __('This username and IP are blocked. Try again in about %d minute(s).', 'advanced-password-policy'),
            $active_lockout_minutes
        );
    }
    $user = get_user_by('login', $attempt_username);
    if (!$user && is_email($attempt_username)) {
        $user = get_user_by('email', $attempt_username);
    }
    if (!$user && $clean_user !== $attempt_username) {
        $user = get_user_by('login', $clean_user);
        if (!$user && is_email($clean_user)) {
            $user = get_user_by('email', $clean_user);
        }
    }

    if (
        $settings['max_login_attempts'] > 0
        // A retry during an active lockout must not recreate or extend the attempt counter.
        && $active_lockout_minutes === 0
        && !in_array('advpp_login_locked', $error_codes, true)
        && array_intersect($credential_error_codes, $error_codes)
    ) {
        $attempt_key = advpp_login_attempt_key('advpp_login_attempt_', $attempt_username);
        $attempts = (int) get_transient($attempt_key) + 1;
        if ($attempts >= $settings['max_login_attempts']) {
            $lock_key = advpp_login_attempt_key('advpp_login_lock_', $attempt_username);
            $lock_expires = time() + ($settings['login_lockout_minutes'] * MINUTE_IN_SECONDS);
            set_transient($lock_key, $lock_expires, $settings['login_lockout_minutes'] * MINUTE_IN_SECONDS);
            delete_transient($attempt_key);
            if ($user) {
                advpp_register_user_login_lockout($user->ID, $lock_key, $attempt_key, $lock_expires);
            }
            // The lockout event is appended after the failed-attempt entry below.
            $login_lockout_started = true;
            $advpp_login_attempt_feedback = sprintf(
                /* translators: %d: duration of the login lockout in minutes */
                __('You have reached the failed-login limit. This username and IP are blocked for %d minute(s).', 'advanced-password-policy'),
                $settings['login_lockout_minutes']
            );
        } else {
            set_transient($attempt_key, $attempts, $settings['login_attempt_window_minutes'] * MINUTE_IN_SECONDS);
            $attempts_left = $settings['max_login_attempts'] - $attempts;
            $advpp_login_attempt_feedback = sprintf(
                /* translators: %d: failed login attempts remaining before lockout */
                _n('%d attempt remaining before lockout.', '%d attempts remaining before lockout.', $attempts_left, 'advanced-password-policy'),
                $attempts_left
            );
        }
    }

    // Classify known accounts for the login audit.
    $excluded = $user ? (advpp_is_user_excluded($user->ID) ? 1 : 0) : null;

    advpp_append_login_log([
        'time'       => time(),
        'user_id'    => $user ? $user->ID : 0,
        'user_login' => $clean_user !== '' ? $clean_user : '(empty)',
        'status'     => 'failed',
        'reason'     => $reason,
        'ip'         => advpp_get_client_ip(),
        'excluded'   => $excluded,
    ]);

    if ($login_lockout_started) {
        // Login logs are newest-first, so insert the lockout transition after its triggering failure.
        advpp_append_login_log([
            'time'       => time(),
            'user_id'    => $user ? $user->ID : 0,
            'user_login' => $clean_user !== '' ? $clean_user : '(empty)',
            'status'     => 'locked',
            'reason'     => 'login_lockout_started',
            'ip'         => advpp_get_client_ip(),
            'excluded'   => $excluded,
        ]);

        advpp_send_login_lockout_notification([
            'username'  => $clean_user !== '' ? $clean_user : '(empty)',
            'ip'        => advpp_get_client_ip(),
            'timestamp' => time(),
        ]);
    }
}, 10, 2);

/**
 * Show a clear message on the Lost Password screen for older expiration links.
 */
add_filter('login_message', function ($message) {
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only display flag after redirect.
    $expired_flag = isset($_GET['advpp_expired']) ? sanitize_key(wp_unslash($_GET['advpp_expired'])) : '';
    if ($expired_flag === '1') {
        $message .= '<div class="message" style="border-left-color:#d63638;">'
            . esc_html__('Your password has expired. Please enter your username or email below to reset it.', 'advanced-password-policy')
            . '</div>';
    }
    return $message;
});

/**
 * Soft warning admin notice when block_policy is set to 'notice'.
 */
add_action('admin_notices', function () {
    $s = advpp_get_settings();
    if ($s['block_policy'] !== 'notice' || $s['expire_days'] <= 0) {
        return;
    }

    $user_id = get_current_user_id();
    if (!$user_id || advpp_is_user_excluded($user_id)) {
        return;
    }

    $last_change = (int) get_user_meta($user_id, ADVPP_META_LAST_CHANGED, true);
    if ($last_change && ((time() - $last_change) / DAY_IN_SECONDS) >= $s['expire_days']) {
        printf(
            '<div class="notice notice-error"><p>%s <a href="%s">%s</a></p></div>',
            esc_html__('Your password has expired. Please update it as soon as possible.', 'advanced-password-policy'),
            esc_url(get_edit_profile_url($user_id)),
            esc_html__('Change Password Now', 'advanced-password-policy')
        );
    }
});

/**
 * Daily WP-Cron: send warning emails to local users nearing expiration.
 */
add_action(ADVPP_CRON_HOOK, function ($offset = 0) {
    $s = advpp_get_settings();
    if ($s['expire_days'] <= 0 || $s['warning_days'] <= 0) {
        return;
    }

    $batch_size = $s['warning_email_batch_size'];
    $offset = max(0, absint($offset));
    $users = get_users([
        'fields' => ['ID', 'user_email', 'display_name'],
        'number' => $batch_size,
        'offset' => $offset,
        'orderby' => 'ID',
        'order' => 'ASC',
    ]);
    $now   = time();

    foreach ($users as $user) {
        if (advpp_is_user_excluded($user->ID)) {
            continue;
        }

        $last_change = (int) get_user_meta($user->ID, ADVPP_META_LAST_CHANGED, true);
        if (!$last_change) {
            update_user_meta($user->ID, ADVPP_META_LAST_CHANGED, $now);
            continue;
        }

        $age_days = ($now - $last_change) / DAY_IN_SECONDS;
        if ($age_days >= ($s['expire_days'] - $s['warning_days']) && $age_days < $s['expire_days']) {
            $last_warn = (int) get_user_meta($user->ID, ADVPP_META_WARNING_SENT, true);
            if (!$last_warn || ($now - $last_warn) >= (23 * HOUR_IN_SECONDS)) {
                $days_left = (int) ceil($s['expire_days'] - $age_days);

                $subject = apply_filters(
                    'advpp_expiration_email_subject',
                    __('Your password will expire soon', 'advanced-password-policy'),
                    $user,
                    $days_left
                );

                $body = apply_filters(
                    'advpp_expiration_email_body',
                    sprintf(
                        /* translators: 1: Display name, 2: Days left, 3: Reset URL */
                        __("Hello %1\$s,\n\nYour password will expire in %2\$d day(s). Please update it here:\n%3\$s", 'advanced-password-policy'),
                        $user->display_name,
                        $days_left,
                        wp_lostpassword_url()
                    ),
                    $user,
                    $days_left
                );

                if (wp_mail($user->user_email, $subject, $body)) {
                    update_user_meta($user->ID, ADVPP_META_WARNING_SENT, $now);
                }
            }
        }
    }

    if (count($users) === $batch_size) {
        wp_schedule_single_event(time() + 10, ADVPP_CRON_HOOK, [$offset + $batch_size]);
    }
}, 10, 1);

// =========================================================================
// 6. WP-CLI COMMANDS
// =========================================================================

if (defined('WP_CLI') && WP_CLI) {
    /**
     * Manage Advanced Password Policy status and timers.
     */
    class ADVPP_CLI_Commands {

        /**
         * Check password expiration and compliance for all local users.
         *
         * ## EXAMPLES
         *     wp advpp status
         */
        public function status() {
            $users    = get_users();
            $now      = time();
            $s        = advpp_get_settings();
            $expired  = [];
            $warning  = [];
            $uninit   = [];
            $excluded = 0;

            foreach ($users as $user) {
                if (advpp_is_user_excluded($user->ID)) {
                    $excluded++;
                    continue;
                }

                $last_change = (int) get_user_meta($user->ID, ADVPP_META_LAST_CHANGED, true);
                if ($last_change === 0) {
                    $uninit[] = $user->user_login;
                    continue;
                }

                $age_days = ($now - $last_change) / DAY_IN_SECONDS;
                if ($s['expire_days'] > 0 && $age_days >= $s['expire_days']) {
                    $expired[] = $user->user_login;
                } elseif ($s['expire_days'] > 0 && $age_days >= ($s['expire_days'] - $s['warning_days'])) {
                    $warning[] = $user->user_login;
                }
            }

            if ($excluded > 0) {
                /* translators: %d is the number of users excluded by LDAP or role rules. */
                WP_CLI::log(sprintf(__('Excluded %d user(s) via LDAP/Role rules.', 'advanced-password-policy'), $excluded));
            }
            if ($expired) {
                /* translators: %s is a comma-separated list of usernames whose passwords expired. */
                WP_CLI::error(sprintf(__('Expired passwords: %s', 'advanced-password-policy'), implode(', ', $expired)));
            }
            if ($warning) {
                /* translators: %s is a comma-separated list of usernames whose passwords are nearing expiration. */
                WP_CLI::warning(sprintf(__('Nearing expiration: %s', 'advanced-password-policy'), implode(', ', $warning)));
            }
            if ($uninit) {
                /* translators: %s is a comma-separated list of usernames whose password timers are not initialized. */
                WP_CLI::warning(sprintf(__('Timer not initialized: %s', 'advanced-password-policy'), implode(', ', $uninit)));
            }

            WP_CLI::success(__('All local user passwords are compliant.', 'advanced-password-policy'));
        }

        /**
         * Force a specific user's password to expire immediately.
         *
         * ## OPTIONS
         * <user>
         * : User ID, user_login, or user_email.
         *
         * ## EXAMPLES
         *     wp advpp expire admin
         */
        public function expire($args) {
            $user = $this->resolve_user($args[0]);
            update_user_meta($user->ID, ADVPP_META_LAST_CHANGED, 1);
            delete_user_meta($user->ID, ADVPP_META_WARNING_SENT);
            /* translators: %s is the user's login name. */
            WP_CLI::success(sprintf(__('Password for "%s" marked as expired.', 'advanced-password-policy'), $user->user_login));
        }

        /**
         * Reset the password expiration timer for a user or all local users.
         *
         * ## OPTIONS
         * [<user>]
         * : User ID, user_login, or user_email.
         *
         * [--all]
         * : Reset timers for all non-excluded users.
         *
         * ## EXAMPLES
         *     wp advpp reset-timer admin
         *     wp advpp reset-timer --all
         */
        public function reset_timer($args, $assoc_args) {
            if (!empty($assoc_args['all'])) {
                $users = get_users(['fields' => 'ID']);
                $count = 0;
                foreach ($users as $uid) {
                    if (advpp_is_user_excluded($uid)) {
                        continue;
                    }
                    update_user_meta($uid, ADVPP_META_LAST_CHANGED, time());
                    delete_user_meta($uid, ADVPP_META_WARNING_SENT);
                    $count++;
                }
                /* translators: %d is the number of local users whose password timer was reset. */
                WP_CLI::success(sprintf(__('Reset password timer for %d local user(s).', 'advanced-password-policy'), $count));
                return;
            }

            if (empty($args[0])) {
                WP_CLI::error(__('Please specify a <user> or pass --all.', 'advanced-password-policy'));
            }

            $user = $this->resolve_user($args[0]);
            update_user_meta($user->ID, ADVPP_META_LAST_CHANGED, time());
            delete_user_meta($user->ID, ADVPP_META_WARNING_SENT);
            /* translators: %s is the user's login name. */
            WP_CLI::success(sprintf(__('Password timer reset for "%s".', 'advanced-password-policy'), $user->user_login));
        }

        private function resolve_user($identifier) {
            $user = is_numeric($identifier) ? get_user_by('id', absint($identifier)) : get_user_by('login', $identifier);
            if (!$user) {
                $user = get_user_by('email', $identifier);
            }
            if (!$user) {
                /* translators: %s is the user identifier that could not be found. */
                WP_CLI::error(sprintf(__('User "%s" not found.', 'advanced-password-policy'), $identifier));
            }
            return $user;
        }
    }

    WP_CLI::add_command('advpp', 'ADVPP_CLI_Commands');
}

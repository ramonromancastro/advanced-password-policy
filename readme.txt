=== Advanced Password Policy & Login Audit ===
Contributors: ramonromancastro
Tags: password policy, password expiration, ldap, login audit, security
Requires at least: 6.0
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 2.2.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Enforce password complexity, rotation history, configurable expiration, daily WP-Cron reminders, LDAP/SSO exclusions, and login auditing.

== Description ==

**Advanced Password Policy & Login Audit** provides enterprise-grade password governance and authentication auditing for WordPress without external dependencies or bloated interfaces.

Whether you manage a standard WordPress site or a corporate environment integrated with LDAP/Active Directory, this plugin ensures local accounts follow strict password standards while keeping externally authenticated users unaffected.

= Key Features =

* **Password Complexity Rules:** Enforce minimum password length alongside configurable requirements for uppercase letters, lowercase letters, numbers, and special symbols.
* **Real-Time Visual Checklist:** Displays a live validation checklist on the Profile, User Edit, and Password Reset screens—supporting both manual typing and WordPress auto-generated passwords.
* **Password History:** Prevents users from reusing their last *N* passwords using WordPress core salted password hashing (`wp_check_password()`).
* **Configurable Expiration & Blocking Policies:**
  * **Redirect (Recommended):** Logs out users with expired passwords and redirects them to the Lost Password screen with a clear expiration notice.
  * **Hard Block (`wp_die`):** Immediately blocks login until the password is reset.
  * **Soft Warning:** Allows login while displaying a persistent admin notice prompting a password change.
* **Automated Daily Email Reminders (WP-Cron):** Sends daily warning emails *X* days before expiration so users can update their password before being locked out.
* **Flexible LDAP & SSO Exclusions:** Exempt externally managed accounts by **WordPress Role** or custom **`user_meta` rules** (supports both `meta_key=meta_value` and non-empty `meta_key` checks).
* **Paginated User Audit & Bulk Actions:** Native WordPress table pagination, compliance status overview, last login timestamp/IP, and single or bulk *Force Expire* and *Reset Timer* actions.
* **Login Log (Success & Failed):** Tracks both successful logins and failed login attempts (`wp_login_failed`) with timestamp, username, status, error reason, IP address, and account type.
* **WP-CLI Commands:** Check compliance (`wp advpp status`), force expiration (`wp advpp expire`), and reset timers (`wp advpp reset-timer`) from the command line.
* **Must-Use Plugin Compatible:** Works seamlessly in `wp-content/plugins/` or `wp-content/mu-plugins/`.

= Developer Hooks & Filters =

* `advpp_is_user_excluded` (filter) — Override exclusion rules programmatically for a given user ID.
* `advpp_audit_users_per_page` (filter) — Customize the number of users displayed per page in the User Audit tab (default: `20`).
* `advpp_expiration_email_subject` (filter) — Customize the warning email subject line.
* `advpp_expiration_email_body` (filter) — Customize the warning email body.
* `advpp_user_password_expired` (action) — Fires when a user attempts to log in with an expired password.

== Installation ==

1. Upload the `advanced-password-policy` folder to the `/wp-content/plugins/` directory, or install it directly through the WordPress **Plugins** screen.
2. Activate the plugin through the **Plugins** menu in WordPress.
3. Navigate to **Password Policy** in the admin sidebar to configure complexity rules, expiration days, LDAP/SSO exclusion rules, and log retention.

*(Optional)* To run it as a Must-Use plugin, copy `advanced-password-policy.php` directly into `/wp-content/mu-plugins/`.

== Frequently Asked Questions ==

= Does this plugin affect users who log in via LDAP or SSO? =

No, as long as your LDAP/SSO plugin stores an identifying `user_meta` key (such as `authenticated_by=ldap` or `mo_ldap_user_dn`) or assigns a specific role. Add the corresponding rule under **Password Policy > Policy Settings > Excluded User Meta Rules** or select the role under **Excluded Roles**.

= How does password history work? =

Whenever a non-excluded user updates or resets their password, a salted hash (`wp_hash_password()`) is appended to the `_advpp_password_history` user meta up to the configured history limit. Plain-text passwords are never stored.

= Can I test password expiration on a single user without changing the global policy? =

Yes. Go to **Password Policy > User Audit** and click **Force Expire** next to the user, or run `wp advpp expire <username>` via WP-CLI.

= What happens when the plugin is uninstalled? =

When deleted from the WordPress **Plugins** screen, `uninstall.php` automatically removes all plugin options (`advpp_settings`, `advpp_login_log`), all `_advpp_*` user metadata, and the scheduled WP-Cron event.

== Changelog ==

= 2.2.0 =
* Added native WordPress pagination and bulk actions (*Force Expire* / *Reset Timer*) to the User Audit table.
* Added failed login attempt logging via `wp_login_failed` with failure reason codes.
* Added branded admin header with inline SVG logo, version badge, and WP-Cron status.
* Enqueued real-time password validation script via `wp_add_inline_script()` with full i18n support and auto-generated password detection.
* Unified all options, hooks, CLI commands, and user metadata under the `advpp_` prefix.
* Added `uninstall.php` for complete cleanup on plugin deletion.

= 1.0.0 =
* Initial release with password complexity validation, expiration enforcement, password history, daily WP-Cron reminders, and WP-CLI support.

== Upgrade Notice ==

= 2.2.0 =
Introduces unified `advpp_` database keys, paginated User Audit with bulk actions, failed login logging, and improved real-time validation for auto-generated passwords.

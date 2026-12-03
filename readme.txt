=== Advanced Password Policy & Login Audit ===
Contributors: ramonromancastro
Tags: password policy, password expiration, ldap, login audit, security
Requires at least: 6.0
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 2.7.1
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
  * **Password reset link (Recommended):** Blocks authentication before issuing a session cookie and provides a direct password reset link.
  * **Hard Block (`wp_die`):** Immediately blocks login until the password is reset.
  * **Soft Warning:** Allows login while displaying a persistent admin notice prompting a password change.
* **Automated Daily Email Reminders (WP-Cron):** Sends daily warning emails *X* days before expiration so users can update their password before being locked out. The number of accounts checked per batch is configurable (1–1,000; default 100); large batches can increase server load and produce email bursts.
* **Flexible LDAP & SSO Exclusions:** Exempt externally managed accounts by **WordPress Role** or custom **`user_meta` rules** (supports both `meta_key=meta_value` and non-empty `meta_key` checks).
* **Paginated User Audit & Bulk Actions:** Native WordPress table pagination, compliance status overview, last login timestamp/IP, and single or bulk *Force Expire*, *Reset Timer*, and login unlock actions. Active login blocks are shown per user.
* **Compliance Report & Policy Preview:** View password expiration status totals and a filterable account list, export the report to CSV, and preview how policy changes affect account status and expiration dates before saving.
* **Login Log (Success & Failed):** Tracks successful logins, failed authentication attempts, when a lockout starts, and attempts rejected during an active lockout, with timestamp, username, status, reason, IP address, and account type. Entries are pruned by age and maximum count; set retention days to `0` to disable age-based pruning.
* **Failed Login Lockout:** Shows the remaining attempts after each incorrect credential and blocks a username/IP pair at the configured limit. The attempt window and lock duration are independently configurable from 1 minute to 24 hours; set the maximum to `0` to disable lockouts.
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

= 2.7.1 =
* Added configurable email notifications sent immediately when a login lockout starts.
* Improved translation handling and sanitization for lockout email settings.

= 2.7.0 =
* Added a password expiration compliance report with status filters and CSV export.
* Added a policy impact preview that shows affected accounts and expiration date changes before settings are saved.

= 2.6.0 =
* Added a configurable user batch size for password expiration reminder processing, with guidance about server and email load.

= 2.5.0 =
* Prevented retries during an active login lockout from resetting the failed-attempt countdown.
* Added per-user lockout status and individual or bulk unlock actions to the user audit table.
* Added a configurable failed-login attempt window and grouped settings into sections.

= 2.4.0 =
* Added configurable failed-login limits and timed username/IP lockouts.
* Counts only incorrect username/password failures and clears the counter after a successful login.

= 2.3.0 =
* Enforced password expiration before issuing authentication cookies and added an explicit reset path.
* Bounded password minimum length and history size; disabling history now removes stored hashes.
* Added age-based login log retention alongside the entry limit.
* Processed expiration reminder emails in batches and capped audit page size.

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

= 2.7.1 =
Sends configured lockout notifications immediately and includes translation and input-handling improvements.

= 2.7.0 =
Adds a compliance report with CSV export and a preview of policy changes before saving.

= 2.6.0 =
Lets administrators tune how many accounts the daily password reminder process checks per batch.

= 2.5.0 =
Adds configurable failed-login windows, lockout status and individual or bulk unlock actions.

= 2.4.0 =
Adds configurable failed-login lockouts by username and source IP.

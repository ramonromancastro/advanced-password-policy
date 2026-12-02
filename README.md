# Advanced Password Policy & Login Audit

A lightweight, enterprise-ready WordPress plugin that enforces password complexity, password history, configurable expiration policies, daily WP-Cron email reminders, flexible LDAP/SSO exclusions, full login auditing (success & failed attempts), and WP-CLI management.

Works seamlessly as both a **standard WordPress plugin** and a **Must-Use (`mu-plugin`)**.

---

## Features

- **Password Complexity Enforcement:** Configurable minimum length, uppercase, lowercase, numbers, and symbols.
- **Real-Time JavaScript Validation:** Live visual checklist on Profile, User Edit, and Password Reset screens (supports manual typing and WordPress auto-generated passwords).
- **Password History:** Prevents users from reusing their last *N* passwords using salted `wp_check_password()` verification.
- **Configurable Expiration & Blocking Policies:**
  - **Password reset link (Recommended):** Blocks authentication before issuing a session cookie and provides a direct password reset link.
  - **Hard Block (`wp_die`):** Blocks login immediately until the password is reset.
  - **Soft Warning:** Allows login while displaying a persistent admin notice prompting a password update.
- **Automated Daily Reminders (WP-Cron):** Sends daily warning emails *X* days before expiration without requiring the user to log in first. The number of accounts checked per batch is configurable (1–1,000; default 100); large batches can increase server load and produce email bursts.
- **Flexible LDAP / SSO Exclusions:** Exclude externally managed accounts by **WordPress Role** or custom **`user_meta` rules** (`meta_key=meta_value` or non-empty `meta_key`).
- **Paginated User Audit & Bulk Actions:** Native WordPress pagination, compliance status, last login/IP, and single or bulk *Force Expire*, *Reset Timer*, and login unlock actions. Active login blocks are shown per user.
- **Compliance Report & Policy Preview:** View password expiration status totals and a filterable account list, export the report to CSV, and preview how policy changes affect account status and expiration dates before saving.
- **Login Log (Success & Failed):** Tracks successful logins, failed authentication attempts, when a lockout starts, and attempts rejected during an active lockout, with timestamp, username, status, reason, IP address, and account type.
- **Login Log Retention:** Prunes entries by configurable age as well as a maximum entry count. Logs contain usernames and IP addresses; set retention days to `0` to disable age-based pruning.
- **Failed Login Lockout:** Shows remaining attempts after each incorrect credential and blocks a username/IP pair at the configured limit. The attempt window and lock duration are independently configurable from 1 minute to 24 hours. Set the attempt limit to `0` to disable lockouts.
- **WP-CLI Integration:** Audit compliance, force expiration, and reset timers from the command line.
- **Clean Uninstall:** Includes `uninstall.php` to remove all options, `_advpp_*` user metadata, and cron events upon deletion.

---

## Requirements

- WordPress **6.0** or higher
- PHP **7.4** or higher

---

## Installation

### Option A: Standard Plugin

1. Clone or download this repository into `wp-content/plugins/`:
   ```bash
   cd wp-content/plugins/
   git clone [https://github.com/your-username/advanced-password-policy.git](https://github.com/your-username/advanced-password-policy.git)
   ```
2. Activate **Advanced Password Policy & Login Audit** from **Plugins > Installed Plugins**.
3. Configure your rules under **Password Policy** in the admin menu.

### Option B: Must-Use Plugin (`mu-plugins`)

1. Copy `advanced-password-policy.php` directly into `wp-content/mu-plugins/`:
   ```bash
   cp advanced-password-policy.php /path/to/wordpress/wp-content/mu-plugins/
   ```
2. The plugin activates automatically and schedules its daily WP-Cron event on `init`.

---

## WP-CLI Commands

| Command | Description |
| :--- | :--- |
| `wp advpp status` | Lists expired local accounts (exit code `1`), accounts nearing expiration, and uninitialized timers. Skips excluded LDAP/Role users. |
| `wp advpp expire <user>` | Immediately marks a user's password as expired (accepts ID, username, or email). |
| `wp advpp reset-timer <user>` | Resets the expiration countdown for a specific user to today. |
| `wp advpp reset-timer --all` | Resets the expiration countdown for all non-excluded local users. |

---

## Developer Hooks & Filters

- `advpp_is_user_excluded` *(filter)* — Override exclusion logic for a specific `$user_id`.
- `advpp_audit_users_per_page` *(filter)* — Change the number of users per page in the User Audit tab (default: `20`).
- `advpp_expiration_email_subject` *(filter)* — Customize the expiration warning email subject.
- `advpp_expiration_email_body` *(filter)* — Customize the expiration warning email body.
- `advpp_user_password_expired` *(action)* — Fires when a user attempts to log in with an expired password.

---

## License

Licensed under the **GNU General Public License v2.0 or later** (`GPL-2.0-or-later`). See the [LICENSE](LICENSE) file for details.

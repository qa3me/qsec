=== QA3 Site Security ===
Contributors: qa3me
Tags: security, firewall, login security, file integrity, csp
Requires at least: 6.6
Requires PHP: 8.3
Tested up to: 7.2
Stable tag: 1.5.2
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Local security for WordPress with a report-first firewall, login controls, CSP previews, and resumable file integrity checks.

== Description ==

QA3 gives site administrators a local dashboard for reviewing WordPress security controls, checking files, and testing changes before enforcing them. Open **Settings > Qsec** to see configuration checks and scan history.

[Project website and setup guide](https://qsec.qa3.me)

* **Report-first firewall.** See a live seven-day chart of reported and blocked requests for the firewall rules. The firewall checks public GET and HEAD requests that reach WordPress. Choose report only, block and report, or off.
* **Native login protection.** Enable a one-minute cooldown for repeated failed password attempts from the same source and login name. Turn on aggregate login reports separately. Choose a dark, light, or device-matched design, pick a local logo, and switch between English and Persian on the form. The optional QA3 credit is off by default, and animations follow the device's reduced-motion preference.
* **Custom login address.** Verify a new login address in your browser before activating it. Activation retires the original sign-in address and the previous custom address. Valid password-reset emails and WordPress recovery continue to work.
* **Database query monitor.** Measure a single visit to the homepage or the Qsec dashboard when WordPress query timing (`SAVEQUERIES`) is already enabled by the site administrator. Review query counts, total database time, and slow queries by type.
* **Security headers.** Check the public home page on demand and see a local grade from A+ to F. Opt in to selected headers for public HTML responses handled by WordPress. Existing PHP headers are preserved. Try Content Security Policy in report-only mode on an individual page.
* **Local file inspection.** Inspect uploads, plugins, and themes for suspicious indicators or matches against hashes you provide. Compare WordPress core files in resumable batches against an imported checksum reference.
* **Configuration review.** Review cached update information, public registration settings, and selected hardening controls. Download an aggregate JSON summary. If the separate [Two-Factor plugin](https://wordpress.org/plugins/two-factor/) is installed, Qsec can also show administrator enrollment totals.
* **English and Persian.** The Persian interface includes right-to-left layouts and Jalali dates. The English login heading uses the included Michroma webfont.

= Privacy and external services =

Qsec runs locally and does not send telemetry, scan results, or login data to a Qsec service. Firewall and optional login reports store daily counts without raw IP addresses, usernames, passwords, or request content. The cooldown uses a short-lived keyed hash for the request source and login name. Scan summaries can be cleared in the dashboard, and a resumable core scan temporarily stores the imported checksum map and progress. The exported JSON does not include site URLs, account names, file paths, or secrets.

The query monitor runs on demand for authenticated administrators. A single report stores only aggregate counts and timings for 10 minutes and is visible to the session that requested it.

For a core comparison, an administrator can open the [WordPress.org checksum service](https://api.wordpress.org/core/checksums/1.0/) and import the matching version and locale. The dashboard header grade uses an anonymous HEAD request to the configured home page on the same origin. The header probe in the CSP preview sends a HEAD request to the current page. The optional Two-Factor plugin is installed separately.

The Qsec settings page links to the developer's website. Administrators may also opt in to a project credit on the login screen. Both links open when someone follows them. Qsec makes no background requests to these sites.

= Copyright and licenses =

QA3 is copyright © 2026 Behzad Qasemi (QA3). The plugin is distributed under GPL-2.0-or-later. The bundled [Vazirmatn 33.003](https://github.com/rastikerdar/vazirmatn/tree/v33.003) and [Michroma](https://github.com/google/fonts/tree/main/ofl/michroma) fonts retain their respective SIL Open Font Licenses in `assets`. [GlassiFy 2.1.2603](https://github.com/Saviru/GlassiFy/tree/ad059cec8fc60f092873f8cc8e92cc6ae973029e) is distributed under the included MIT license in `assets/vendor/glassify-license.txt`. The styled login uses the logo from the WordPress installation, subject to the [WordPress Foundation trademark policy](https://wordpressfoundation.org/trademark-policy/).

== Installation ==

1. Install and activate QA3 on a single-site WordPress installation. If the previous Qsec Security ZIP is active, deactivate it first to retain its settings. Deleting the old copy can remove its stored settings.
2. Open **Settings > Qsec**. Check the firewall report before deciding whether to enable blocking.
3. Choose any optional login, inspection, or hardening controls you want to use. A new installation starts with standard WordPress login.

== Frequently Asked Questions ==

= Does the firewall block requests immediately? =

The default mode records matches and leaves the normal WordPress response in place. Enable **Block and report** to return HTTP 403 on matching paths.

= Which requests are covered by the firewall? =

The firewall checks public GET and HEAD paths that reach WordPress. It does not inspect form bodies or the WordPress REST API. Configure your host or reverse proxy to protect files and traffic handled before WordPress.

= Does the file inspection remove malware? =

File inspection is read-only. It reports indicators and hash matches for review, and shows when scan coverage was limited.

= Is the Content Security Policy enforced by the preview? =

The administrator preview sends a report-only header. Each draft depends on the resources observed on the selected page.

= Can I restore the default login address? =

Clear the login slug in **Settings > Qsec > Login address**. A custom address becomes active after browser verification. Once active, the original address returns 404 on ordinary sign-in visits. Valid recovery links continue using the stable WordPress endpoint. A custom address saved in an older version keeps its original fallback until you verify it. Sites using plain permalinks get a login address with a query parameter. Set `QA3_SECURITY_RECOVERY_MODE` to `true` in `wp-config.php` to restore WordPress's default login routing if you cannot reach your dashboard.

== Screenshots ==

1. The English security dashboard with configuration checks and sample scan history.
2. The dark theme for native WordPress login.
3. The home-page security header grade and optional response headers.
4. The local firewall chart with sample reported and blocked totals.
5. The Persian security dashboard with right-to-left layout and Jalali dates.

== Changelog ==

= 1.5.2 =
* Use a single load of the native login page and translate the retired route response with the plugin text domain.
* Validate password reset parameters and sanitize firewall request paths before inspection.
* Respect the site's existing query timing configuration and preserve the WordPress query log.

= 1.5.1 =
* Corrected the English login wordmark and matched its typography to the footer credit.
* The public build starts with standard WordPress login, uses redistributable webfonts, and includes an explicit opt-in for the QA3 login credit.

= 1.5.0 =
* Added independent controls for MIME type protection, referrer policy and same-origin framing. Each can be turned off from the settings page.
* Updated the dashboard layout, QA3 service card and bilingual login credit.

= 1.4.0 =
* Remove social sign-in and clean up saved provider data on upgrade.
* Verify a custom sign-in address before activation and retire prior sign-in URLs.
* Add local header grades, a live firewall chart, and a direct link for QA3 hardening inquiries.

= 1.3.0 =
* Give dashboard panels and buttons a consistent treatment and revise the English and Persian introduction.
* Improve Persian typography and support reduced motion on the login designs.

= 1.2.0 =
* Redesign the login with a centered glass card, a quiet background, and pointer lighting that respects reduced motion.
* Add an optional custom login address with WordPress recovery compatibility.
* Add an administrator-only database query monitor for a single request.

= 1.1.0 =
* Refresh dark, light, and device-matched login designs with an optional media-library logo and EN/FA controls.
* Add an independent opt-in for the Secured by QA3 project link.

= 1.0.2 =
* Use the QA3 name for the plugin. The dashboard is labeled Qsec.
* Validate encoded firewall paths and sanitize CSP preview tokens before WordPress nonce verification.

= 1.0.1 =
* Use the public Qsec website as the plugin homepage. The dashboard links to the GitHub repository.

= 1.0.0 =
* First stable release with a report-first firewall, security header previews, login controls, and resumable file integrity checks.
* Includes English and Persian dashboards and login screens, with Jalali dates in Persian.

= 0.8.0 =
* Use the Qsec PHP namespace, Michroma for English login headings, and Jalali dates in the Persian interface.
* Make the public login credit an explicit opt-in.

= 0.7.0 =
* Added a local firewall with report-only by default, optional blocking, aggregate reports and recovery-mode bypass.

= 0.6.0 =
* Added opt-in local login reports, temporary password-attempt limits, and reset and recovery paths.
* Added staggered SVG point motion and locally hosted site heading fonts. The bundled Michroma font is covered by its included SIL Open Font License.

= 0.5.0 =
* Renamed to Qsec. Added dark green and light login designs, device appearance, administrator previews, optional SVG motion and copyright, and a public registration review.

= 0.4.0 =
* Renamed to Nivarban Security. Added Persian localization, an on-demand security review, and a privacy-safe report export.

= 0.3.0 =
* Resumable core comparisons, local malware heuristics and optional Two-Factor integration.

= 0.2.0 =
* Added a dashboard, bounded core integrity comparison, local scan history, optional hardening controls and native login styling.

= 0.1.0 =
* Initial private development build.

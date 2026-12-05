<div align="center">
  <img src="docs/images/qsec-cover.png" width="772" alt="Qsec Security, local security for WordPress">
  <h1>Qsec Security</h1>
  <p><strong>Review your WordPress security before enforcing changes.</strong></p>
  <p>WordPress 6.6+ · PHP 8.3+ · GPL-2.0-or-later</p>
  <p><strong>English</strong> · <a href="README.fa.md">فارسی</a></p>
  <p>
    <a href="https://github.com/qa3me/qsec/releases/latest"><strong>Download the installer</strong></a>
    · <a href="https://qsec.qa3.me">Project website</a>
    · <a href="https://qsec.qa3.me/en/guide/index.html">Setup guide</a>
    · <a href="https://doi.org/10.5281/zenodo.24810016">Zenodo DOI</a>
  </p>
</div>

## Inside the dashboard

<p align="center">
  <img src="docs/images/qsec-dashboard-en.png" width="880" alt="Qsec dashboard with file findings, a seven-day chart, and WordPress configuration checks">
</p>
<p align="center"><sub>Qsec running on a local WordPress installation with sample data.</sub></p>

## Security controls

| Control | What you can do |
| --- | --- |
| **Report-first firewall** | Review matches on selected configuration and version-control paths. Then choose report only, block and report, or off. Checks cover public GET and HEAD requests that reach WordPress. |
| **Content Security Policy preview** | Preview a policy in report-only mode on a selected page. Inspect the resource origins the browser observed and the headers the page returns before adopting a policy. |
| **Security headers** | Grade the public home page and selectively add headers to public HTML responses handled by WordPress. Review the response after configuring your server or cache. |
| **Login protection** | Review aggregate login failures and optionally enable a short cooldown for repeated password failures. Use the dark, light, or system theme with native WordPress login and recovery. Authenticator apps and recovery codes are available through the separate [Two-Factor plugin](https://wordpress.org/plugins/two-factor/). |
| **Custom login address** | Verify a replacement address before activating it. Ordinary sign-in at the retired address stops while valid reset links continue to work. |
| **File integrity and inspection** | Compare core files against an imported WordPress checksum reference in resumable batches. Inspect uploads, plugins, and themes for suspicious indicators or matches against hashes you provide. Inspection is read-only. |

## Install

1. Download the `qa3-site-security` installer ZIP from [Releases](https://github.com/qa3me/qsec/releases).
2. In single-site WordPress, go to **Plugins → Add New Plugin → Upload Plugin**. Upload the ZIP and activate Qsec Security.
3. Open **Settings → Qsec** and review the firewall report before enabling optional blocking.

New installations keep the standard WordPress login. The QA3 credit on styled login screens is optional and off by default. If a previous `qsec-security` installation uses the shared settings, back up the database, deactivate the older plugin before switching, and keep the old copy inactive until the migration is verified. Its WordPress uninstall action can erase the shared settings.

The English and Persian interfaces include a right-to-left layout and Jalali dates in Persian. See the [project guide](docs/PROJECT-en.md) for how to use the controls.

## Privacy

Qsec processes reports and file checks on your WordPress site. Firewall and optional login reports keep daily totals. The cooldown uses a short-lived keyed identifier for the login name and request source. Qsec runs without a Qsec account, telemetry, or a cloud service. Scan summaries can be cleared from the dashboard.

## Source and support

The local checks need PHP 8.3+ and Node.js. Run the PHP scripts and JavaScript tests in [`tests/`](tests/).

Use [GitHub Issues](https://github.com/qa3me/qsec/issues) for questions and ordinary bug reports. For vulnerabilities, see the [security policy](SECURITY.md).

Copyright © 2026 **Behzad Qasemi (QA3)**. Qsec is distributed under [GPL-2.0-or-later](LICENSE). [Michroma](assets/michroma-ofl.txt) and [Vazirmatn](assets/vazirmatn-ofl.txt) are distributed under the SIL Open Font License. [GlassiFy](assets/vendor/glassify-license.txt) is distributed under the MIT license.

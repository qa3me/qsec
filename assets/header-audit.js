(function () {
	'use strict';

	const safeReferrers = new Set(['no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin']);
	const otherReferrers = new Set(['no-referrer-when-downgrade', 'origin', 'origin-when-cross-origin', 'unsafe-url']);
	const restrictedFeatures = new Set(['camera', 'clipboard-read', 'clipboard-write', 'display-capture', 'geolocation', 'hid', 'microphone', 'payment', 'serial', 'usb', 'xr-spatial-tracking']);
	const exactCspHost = /^(?:https:\/\/)?[-a-z0-9]+(?:\.[-a-z0-9]+)*(?::\d{1,5})?(?:\/[^*\s?#]*)?$/i;

	function cspPolicies(value) {
		return value.split(',').map((policy) => {
			const directives = new Map();
			for (const entry of policy.split(';')) {
				const [name, ...tokens] = entry.trim().split(/\s+/);
				const directive = name.toLowerCase();
				if (/^[a-z][a-z0-9-]*$/.test(directive) && !directives.has(directive)) {
					directives.set(directive, tokens);
				}
			}
			return directives;
		});
	}

	function scriptRestriction(sources, type) {
		const tokens = sources.map((source) => source.toLowerCase());
		const hasNonceOrHash = tokens.some((source) => /^'(?:nonce-[a-z0-9+/_-]{22,}|sha256-[a-z0-9+/_-]{43}|sha384-[a-z0-9+/_-]{64}|sha512-[a-z0-9+/_-]{86})={0,2}'$/.test(source));
		if (tokens.includes("'unsafe-eval'") || tokens.includes("'wasm-unsafe-eval'")) {
			return false;
		}
		if (type === 'script-src') {
			return true;
		}
		if (type === 'script-src-attr') {
			return !tokens.includes("'unsafe-inline'") || hasNonceOrHash;
		}
		if (tokens.includes("'strict-dynamic'") && hasNonceOrHash) {
			return true;
		}
		return tokens.every((source) => {
			if (["'self'", "'none'", "'report-sample'", "'inline-speculation-rules'"].includes(source) || exactCspHost.test(source)) {
				return true;
			}
			return hasNonceOrHash && (/^'(?:nonce-|sha(?:256|384|512)-)/.test(source) || source === "'strict-dynamic'" || source === "'unsafe-inline'");
		});
	}

	function limitsScripts(policies) {
		return ['script-src', 'script-src-elem', 'script-src-attr'].every((type) => policies.some((directives) => {
			const effective = directives.get(type) ?? directives.get('script-src') ?? directives.get('default-src');
			return effective !== undefined && scriptRestriction(effective, type);
		}));
	}

	function framingStatus(policies, frameOptions) {
		const frameAncestors = policies.map((directives) => directives.get('frame-ancestors')).filter((tokens) => tokens !== undefined);
		if (frameAncestors.length > 0) {
			return frameAncestors.some((sources) => sources.every((source) => /^(?:'self'|'none')$/i.test(source) || exactCspHost.test(source))) ? 'pass' : 'review';
		}
		return checkedValue(frameOptions, /^(?:deny|sameorigin)$/i.test(frameOptions));
	}

	function hstsMaxAge(value) {
		const seen = new Set();
		let maxAge = 0;
		for (const part of value.split(';').map((directive) => directive.trim()).filter(Boolean)) {
			const directive = /^([!#$%&'*+.^_`|~\w-]+)(?:\s*=\s*("[\x20-\x21\x23-\x7e]*"|[!#$%&'*+.^_`|~\w-]+))?$/.exec(part);
			if (!directive || seen.has(directive[1].toLowerCase())) {
				return 0;
			}
			const name = directive[1].toLowerCase();
			const argument = directive[2];
			seen.add(name);
			if (name === 'max-age') {
				const age = /^(?:"(\d+)"|(\d+))$/.exec(argument || '');
				if (!age) {
					return 0;
				}
				maxAge = Number(age[1] || age[2]);
			} else if (name === 'includesubdomains' && argument !== undefined) {
				return 0;
			}
		}
		return maxAge;
	}

	function restrictsReferrer(value) {
		const policy = value.toLowerCase().split(',').map((part) => part.trim()).reverse().find((part) => safeReferrers.has(part) || otherReferrers.has(part));
		return safeReferrers.has(policy);
	}

	function permissionOrigin(token) {
		if (!/^"https?:\/\/[-.a-z0-9*]+(?::\d{1,5})?"$/i.test(token)) {
			return false;
		}
		try {
			const origin = new URL(token.slice(1, -1));
			return /^[*]\.[-a-z0-9]+(?:\.[-a-z0-9]+)+$/i.test(origin.hostname) || /^[-a-z0-9]+(?:\.[-a-z0-9]+)*$/i.test(origin.hostname);
		} catch {
			return false;
		}
	}

	function restrictsPermissions(value) {
		const directives = new Map();
		for (const part of value.trim().split(/\s*,\s*/)) {
			const entry = /^([a-z][a-z0-9-]*)=(\*|self|"[^"]*"|\(([^()]*)\))(?:;report-to=[a-z*][a-z0-9_.*:/-]*)?$/.exec(part);
			if (!entry) {
				return false;
			}
			const [, feature, allowlist, members] = entry;
			const tokens = members === undefined ? [allowlist] : members.trim().split(/ +/).filter(Boolean);
			if (!tokens.every((token) => token === '*' || token === 'self' || permissionOrigin(token))) {
				return false;
			}
			directives.set(feature, !tokens.includes('*'));
		}
		return Array.from(restrictedFeatures).some((feature) => directives.get(feature));
	}

	function checkedValue(value, passed) {
		return passed ? 'pass' : value ? 'review' : 'missing';
	}

	function gradeHeaders(headers, url) {
		const get = (name) => (headers.get(name) || '').trim();
		const https = url.protocol === 'https:';
		const local = /^(?:localhost|.*\.localhost|127(?:\.\d+){3}|\[::1\])\.?$/i.test(url.hostname);
		const csp = get('Content-Security-Policy');
		const policies = cspPolicies(csp);
		const reportOnly = get('Content-Security-Policy-Report-Only');
		const hsts = get('Strict-Transport-Security');
		const nosniff = get('X-Content-Type-Options');
		const referrer = get('Referrer-Policy');
		const permissions = get('Permissions-Policy');
		const checks = [
			{ id: 'https', state: https ? 'pass' : local ? 'na' : 'review' },
			{ id: 'hsts', state: https ? checkedValue(hsts, hstsMaxAge(hsts) >= 31536000) : 'na' },
			{ id: 'csp', state: csp ? checkedValue(csp, limitsScripts(policies)) : reportOnly ? 'report-only' : 'missing' },
			{ id: 'frame', state: framingStatus(policies, get('X-Frame-Options')) },
			{ id: 'nosniff', state: checkedValue(nosniff, /^nosniff$/i.test(nosniff)) },
			{ id: 'referrer', state: checkedValue(referrer, restrictsReferrer(referrer)) },
			{ id: 'permissions', state: checkedValue(permissions, restrictsPermissions(permissions)) },
		];
		const passed = checks.filter(({ state }) => state === 'pass').length;
		const applicable = checks.filter(({ state }) => state !== 'na').length;
		const ratio = passed / applicable;
		const scale = [[1, https ? 'A+' : 'A'], [.85, 'A'], [.70, 'B'], [.55, 'C'], [.40, 'D'], [1 / applicable, 'E'], [0, 'F']];
		return { grade: scale.find(([threshold]) => ratio >= threshold)[1], passed, applicable, checks };
	}

	async function checkHome(rawTarget, adminUrl, fetcher) {
		let target;
		try {
			target = new URL(rawTarget);
		} catch {
			throw new Error('origin');
		}
		if (!/^https?:$/.test(target.protocol) || target.origin !== new URL(adminUrl).origin || target.username || target.password) {
			throw new Error('origin');
		}
		target.search = '';
		target.hash = '';
		const controller = new AbortController();
		const timeout = setTimeout(() => controller.abort(), 10000);
		try {
			const response = await fetcher(target.href, {
				method: 'HEAD',
				mode: 'same-origin',
				redirect: 'manual',
				credentials: 'omit',
				cache: 'no-store',
				referrerPolicy: 'no-referrer',
				signal: controller.signal,
			});
			if (response.type === 'opaqueredirect' || response.redirected || (response.status >= 300 && response.status < 400)) {
				throw new Error('redirect');
			}
			if (response.url && new URL(response.url).origin !== target.origin) {
				throw new Error('origin');
			}
			if (!response.ok || !/^(?:text\/html|application\/xhtml\+xml)(?:\s*;|\s*$)/i.test(response.headers.get('Content-Type') || '')) {
				throw new Error('response');
			}
			return { ...gradeHeaders(response.headers, target), status: response.status };
		} finally {
			clearTimeout(timeout);
		}
	}

	if (typeof module === 'object' && module.exports) {
		module.exports = { gradeHeaders, checkHome };
	}
	if (typeof document === 'undefined') {
		return;
	}

	function initialize() {
		const audit = document.getElementById('qa3-header-audit');
		if (!audit || !window.fetch || !window.AbortController) {
			return;
		}
		const button = audit.querySelector('button[data-audit-target]');
		const status = audit.querySelector('[role="status"]');
		const result = audit.querySelector('[data-audit-result]');
		const score = result.querySelector('[data-audit-score]');
		const count = result.querySelector('[data-audit-count]');
		const http = result.querySelector('[data-audit-http]');
		const messages = { origin: status.dataset.origin, redirect: status.dataset.redirect, response: status.dataset.response };
		button.addEventListener('click', async () => {
			button.disabled = true;
			result.hidden = true;
			status.classList.remove('screen-reader-text');
			status.textContent = status.dataset.loading;
			try {
				const report = await checkHome(button.dataset.auditTarget, window.location.href, (url, options) => window.fetch(url, options));
				score.textContent = report.grade;
				score.dataset.rating = /^A/.test(report.grade) ? 'good' : report.grade === 'F' ? 'poor' : 'review';
				count.textContent = count.dataset.auditCount.replace('%1$d', report.passed).replace('%2$d', report.applicable);
				http.textContent = 'HEAD · HTTP ' + report.status;
				for (const check of report.checks) {
					const badge = result.querySelector('[data-audit-check="' + check.id + '"]');
					badge.dataset.state = check.state;
					badge.textContent = result.getAttribute('data-' + check.state);
				}
				result.hidden = false;
				status.classList.add('screen-reader-text');
				status.textContent = status.dataset.complete.replace('%s', report.grade);
			} catch (error) {
				status.textContent = Object.hasOwn(messages, error.message) ? messages[error.message] : status.dataset.error;
			} finally {
				button.disabled = false;
			}
		});
		button.hidden = false;
	}

	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', initialize, { once: true });
	} else {
		initialize();
	}
}());

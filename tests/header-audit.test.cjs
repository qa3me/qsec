const { test } = require('node:test');
const assert = require('node:assert/strict');
const { gradeHeaders, checkHome } = require('../assets/header-audit.js');

const home = 'https://example.test/wordpress/';
const admin = home + 'wp-admin/options-general.php?page=qa3-wp-security';
const complete = {
	'Content-Security-Policy': "default-src 'self'; object-src 'none'; frame-ancestors 'self'",
	'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
	'X-Content-Type-Options': 'nosniff',
	'Referrer-Policy': 'no-referrer, strict-origin-when-cross-origin',
	'Permissions-Policy': 'camera=(), microphone=(), geolocation=(self)',
};

const grade = (values, url = home) => gradeHeaders(new Headers(values), new URL(url));
const checks = (result) => Object.fromEntries(result.checks.map(({ id, state }) => [id, state]));

test('the strongest grade requires a passing HTTPS response on every check', () => {
	const result = grade(complete);
	assert.equal(result.grade, 'A+');
	assert.equal(result.passed, 7);
	assert.equal(result.applicable, 7);
	assert.equal(grade({ ...complete, 'Permissions-Policy': '' }).grade, 'A');
	assert.equal(grade({}, 'http://public.example.com/').grade, 'F');
});

test('plain local HTTP excludes HSTS and still identifies transport security as unavailable', () => {
	const result = grade(complete, 'http://127.0.0.1:8080/');
	assert.equal(checks(result).hsts, 'na');
	assert.equal(checks(result).https, 'na');
	assert.equal(result.applicable, 5);
	assert.equal(result.grade, 'A');
	assert.equal(checks(grade(complete, 'http://public.example.com/')).https, 'review');
});

test('HSTS requires a suitable positive lifetime and valid directive syntax', () => {
	for (const value of ['max-age=0', 'max-age=two', 'max-age=3600', 'max-age=31536000; max-age=0', 'max-age=31536000; includeSubDomains=no']) {
		assert.equal(checks(grade({ 'Strict-Transport-Security': value })).hsts, 'review', value);
	}
	assert.equal(checks(grade({ 'Strict-Transport-Security': 'IncludeSubDomains; MAX-AGE="31536000"' })).hsts, 'pass');
});

test('report-only CSP cannot earn an enforcement or framing check', () => {
	const result = grade({ 'Content-Security-Policy-Report-Only': complete['Content-Security-Policy'] });
	assert.equal(checks(result).csp, 'report-only');
	assert.equal(checks(result).frame, 'missing');
});

test('CSP evaluates effective script restrictions across independent policies', () => {
	for (const value of ["report-to logs", 'default-src *', "script-src 'self'; script-src-attr 'unsafe-inline'", "default-src 'self' 'unsafe-eval'", "script-src nonsense@broken", "script-src 'nonce-AA' 'unsafe-inline'"]) {
		assert.equal(checks(grade({ 'Content-Security-Policy': value })).csp, 'review', value);
	}
	for (const value of ["script-src ; default-src *", "script-src * , default-src 'self'", "script-src 'nonce-AbCdEfGhIjKlMnOpQrStUv' 'strict-dynamic' https: 'unsafe-inline'", 'script-src https://static.example.test']) {
		assert.equal(checks(grade({ 'Content-Security-Policy': value })).csp, 'pass', value);
	}
});

test('an enforced frame-ancestors directive takes precedence over X-Frame-Options', () => {
	const framed = (csp, xfo) => checks(grade({ 'Content-Security-Policy': csp, 'X-Frame-Options': xfo })).frame;
	assert.equal(framed("default-src 'self'", 'SAMEORIGIN'), 'pass');
	assert.equal(framed("frame-ancestors 'self' https://staff.example.test", 'ALLOWALL'), 'pass');
	assert.equal(framed('frame-ancestors *', 'DENY'), 'review');
	assert.equal(framed("frame-ancestors * , frame-ancestors 'none'", 'DENY'), 'pass');
	assert.equal(framed("default-src 'self'", 'DENY, SAMEORIGIN'), 'review');
	assert.equal(framed("default-src 'self'", ''), 'missing');
});

test('browser header checks require protective values', () => {
	const result = grade({
		'X-Content-Type-Options': 'something-else',
		'Referrer-Policy': 'no-referrer, unsafe-url',
		'Permissions-Policy': 'camera=(), camera=*',
	});
	assert.equal(checks(result).nosniff, 'review');
	assert.equal(checks(result).referrer, 'review');
	assert.equal(checks(result).permissions, 'review');
	assert.equal(checks(grade({ 'Referrer-Policy': 'no-referrer, unrecognized' })).referrer, 'pass');
	assert.equal(checks(grade({ 'Permissions-Policy': 'unsupported=(), camera=none' })).permissions, 'review');
	assert.equal(checks(grade({ 'Permissions-Policy': 'camera=(* self)' })).permissions, 'review');
	assert.equal(checks(grade({ 'Permissions-Policy': 'camera=self' })).permissions, 'pass');
	assert.equal(checks(grade({ 'Permissions-Policy': 'camera="https://video.example.test"' })).permissions, 'pass');
	assert.equal(checks(grade({ 'Permissions-Policy': 'camera=(self "https://video.example.test"), microphone=*' })).permissions, 'pass');
});

test('the home probe sends an anonymous HEAD to the exact admin origin and returns only its grade and safe metadata', async () => {
	const result = await checkHome(home + '?token=private#ignored', admin, async (url, options) => {
		assert.equal(url, home);
		assert.equal(options.method, 'HEAD');
		assert.equal(options.mode, 'same-origin');
		assert.equal(options.redirect, 'manual');
		assert.equal(options.credentials, 'omit');
		assert.equal(options.cache, 'no-store');
		assert.equal(options.referrerPolicy, 'no-referrer');
		assert.ok(options.signal instanceof AbortSignal);
		return new Response(null, { headers: { 'Content-Type': 'text/html; charset=UTF-8', 'Set-Cookie': 'account=secret', ...complete } });
	});
	assert.equal(result.grade, 'A+');
	assert.equal(result.status, 200);
	assert.doesNotMatch(JSON.stringify(result), /account|secret|private|default-src/);
});

test('a different origin or embedded credentials never cause a fetch', async () => {
	for (const target of ['https://other.example.test/', 'http://example.test/', 'https://example.test:8443/', 'https://user:pass@example.test/', 'javascript:alert(1)', '/wordpress/']) {
		await assert.rejects(checkHome(target, admin, () => assert.fail('unexpected fetch')), { message: 'origin' });
	}
});

test('redirects, errors and non-HTML responses produce no grade', async () => {
	await assert.rejects(checkHome(home, admin, async () => new Response(null, { status: 301, headers: { Location: 'https://other.example.test/' } })), { message: 'redirect' });
	await assert.rejects(checkHome(home, admin, async () => ({ type: 'opaqueredirect', status: 0 })), { message: 'redirect' });
	await assert.rejects(checkHome(home, admin, async () => new Response(null, { status: 404, headers: { 'Content-Type': 'text/html' } })), { message: 'response' });
	await assert.rejects(checkHome(home, admin, async () => new Response(null, { headers: { 'Content-Type': 'application/json' } })), { message: 'response' });
	await assert.rejects(checkHome(home, admin, async () => ({ type: 'basic', status: 200, ok: true, url: 'https://other.example.test/' })), { message: 'origin' });
});

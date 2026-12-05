(function () {
	'use strict';
	const activity = document.querySelector('[data-qsec-firewall-live]');
	if (!activity) return;

	const chart = activity.querySelector('[data-firewall-chart]');
	const daily = activity.querySelector('[data-firewall-daily]');
	const rules = activity.querySelector('[data-firewall-rules]');
	const details = activity.querySelector('[data-firewall-details]');
	const clear = activity.querySelector('[data-firewall-clear]');
	const status = activity.querySelector('[data-firewall-status]');
	const endpoint = new URL(activity.dataset.ajax, document.baseURI);
	if (endpoint.origin !== window.location.origin) return;
	endpoint.searchParams.set('action', activity.dataset.action);

	const refreshInterval = 15000;
	let nextRefresh = Date.now() + refreshInterval;
	let inView = !('IntersectionObserver' in window);
	let timer;
	let refreshing = false;
	let stopped = false;
	let failures = 0;
	let previous;

	function schedule() {
		window.clearTimeout(timer);
		if (inView && !document.hidden && !refreshing && !stopped) {
			timer = window.setTimeout(refresh, Math.max(0, nextRefresh - Date.now()));
		}
	}

	function disconnect() {
		stopped = true;
		status.hidden = false;
		status.textContent = activity.dataset.error;
	}

	async function refresh() {
		if (!inView || document.hidden || refreshing || stopped) return;
		refreshing = true;
		const request = new AbortController();
		const timeout = window.setTimeout(() => request.abort(), 10000);
		try {
			const response = await fetch(endpoint, {
				method: 'GET',
				mode: 'same-origin',
				credentials: 'same-origin',
				redirect: 'error',
				cache: 'no-store',
				headers: { 'X-Qsec-Nonce': activity.dataset.nonce },
				signal: request.signal,
			});
			if (response.status === 400 || response.status === 401 || response.status === 403) {
				disconnect();
				return;
			}
			const payload = response.ok ? await response.json() : null;
			const data = payload?.data;
			if (!payload?.success || typeof data?.hasActivity !== 'boolean' ||
				typeof data.chart !== 'string' || typeof data.daily !== 'string' || typeof data.rules !== 'string') {
				throw new Error('Invalid firewall activity.');
			}
			failures = 0;
			// The authenticated, same-origin route renders these escaped fragments with the same PHP as the page.
			if (data.chart !== previous?.chart) chart.innerHTML = data.chart;
			if (data.daily !== previous?.daily) daily.innerHTML = data.daily;
			if (data.rules !== previous?.rules) rules.innerHTML = data.rules;
			details.hidden = !data.hasActivity;
			clear.hidden = !data.hasActivity;
			previous = data;
		} catch {
			if (++failures >= 3) disconnect();
		} finally {
			window.clearTimeout(timeout);
			refreshing = false;
			nextRefresh = Date.now() + refreshInterval;
			schedule();
		}
	}

	if (!inView) {
		new IntersectionObserver(([entry]) => {
			inView = entry.isIntersecting;
			schedule();
		}).observe(activity);
	}
	document.addEventListener('visibilitychange', schedule);
	schedule();
}());

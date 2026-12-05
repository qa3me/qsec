(() => {
	'use strict';
	const control = document.getElementById('qa3-login-logo-control');
	if (!control || !window.wp?.media) return;

	const input = document.getElementById('qa3-login-logo-id');
	const preview = document.getElementById('qa3-login-logo-preview');
	const choose = document.getElementById('qa3-login-logo-choose');
	const reset = document.getElementById('qa3-login-logo-reset');
	const types = ['image/png', 'image/jpeg', 'image/webp', 'image/avif'];
	let picker;

	choose.addEventListener('click', () => {
		if (!picker) {
			picker = window.wp.media({
				title: control.dataset.dialogTitle,
				button: { text: control.dataset.dialogButton },
				library: { type: types },
				multiple: false,
			});
			picker.on('select', () => {
				const selected = picker.state().get('selection').first()?.toJSON();
				if (!selected || !types.includes(selected.mime)) return;
				const url = new URL(selected.sizes?.medium?.url || selected.url, location.href);
				if (url.origin !== location.origin) return;
				input.value = String(selected.id);
				preview.src = url.href;
				reset.disabled = false;
			});
		}
		picker.open();
	});
	reset.addEventListener('click', () => {
		input.value = '0';
		preview.src = control.dataset.defaultSrc;
		reset.disabled = true;
		choose.focus();
	});
})();

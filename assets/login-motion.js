(() => {
	const card = document.querySelector('.qsec-login-frame');
	const ambient = document.querySelector('.qsec-login-ambient');
	const motion = window.matchMedia('(any-hover: hover) and (any-pointer: fine) and (prefers-reduced-motion: no-preference)');
	if (!card || !ambient) return;

	let frame = 0;
	let pointer;

	function resetCard() {
		card.classList.remove('qsec-login-frame--following');
		card.style.removeProperty('--qsec-tilt-x');
		card.style.removeProperty('--qsec-tilt-y');
		card.style.removeProperty('--qsec-light-x');
		card.style.removeProperty('--qsec-light-y');
	}

	function reset() {
		window.cancelAnimationFrame(frame);
		frame = 0;
		resetCard();
		ambient.style.removeProperty('--qsec-drift-x');
		ambient.style.removeProperty('--qsec-drift-y');
	}

	function paint() {
		frame = 0;
		const { clientX, clientY } = pointer;
		const rect = card.getBoundingClientRect();
		const x = (clientX - rect.left) / rect.width;
		const y = (clientY - rect.top) / rect.height;
		ambient.style.setProperty('--qsec-drift-x', `${(clientX / window.innerWidth - .5) * 28}px`);
		ambient.style.setProperty('--qsec-drift-y', `${(clientY / window.innerHeight - .5) * 20}px`);

		if (x < 0 || x > 1 || y < 0 || y > 1) {
			resetCard();
			return;
		}

		card.classList.add('qsec-login-frame--following');
		card.style.setProperty('--qsec-tilt-x', `${((.5 - y) * 5).toFixed(2)}deg`);
		card.style.setProperty('--qsec-tilt-y', `${((x - .5) * 6).toFixed(2)}deg`);
		card.style.setProperty('--qsec-light-x', `${(x * 100).toFixed(1)}%`);
		card.style.setProperty('--qsec-light-y', `${(y * 100).toFixed(1)}%`);
	}

	function move(event) {
		if (event.pointerType !== 'mouse' && event.pointerType !== 'pen') return;
		pointer = event;
		if (!frame) frame = window.requestAnimationFrame(paint);
	}

	function sync() {
		if (motion.matches) {
			window.addEventListener('pointermove', move, { passive: true });
			return;
		}
		window.removeEventListener('pointermove', move);
		reset();
	}

	window.addEventListener('blur', reset);
	document.documentElement.addEventListener('pointerleave', reset);
	motion.addEventListener('change', sync);
	sync();
})();

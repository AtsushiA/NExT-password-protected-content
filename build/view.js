(()=>{
/**
 * Client-side password protection with AES-256-GCM decryption (PBKDF2-SHA256 key)
 */

// Decode base64 to bytes
function base64ToBytes(base64) {
	if (!base64 || typeof base64 !== 'string') {
		throw new Error('Invalid base64 input');
	}
	const binaryString = atob(base64.trim().replace(/\s/g, ''));
	const bytes = new Uint8Array(binaryString.length);
	for (let i = 0; i < binaryString.length; i++) {
		bytes[i] = binaryString.charCodeAt(i);
	}
	return bytes;
}

// Parse the encrypted payload produced by render.php
function parsePayload(payloadBase64) {
	const payload = JSON.parse(new TextDecoder('utf-8').decode(base64ToBytes(payloadBase64)));
	const iterations = Number(payload.i);
	if (payload.v !== 1 || !Number.isInteger(iterations) || iterations < 100000 || iterations > 5000000) {
		throw new Error('Unsupported payload');
	}
	return {
		iterations,
		salt: base64ToBytes(payload.s),
		iv: base64ToBytes(payload.n),
		ciphertext: base64ToBytes(payload.c),
	};
}

// Derive the AES-GCM key from the password (PBKDF2-SHA256) and decrypt.
// A wrong password fails GCM authentication and throws.
async function decryptPayload(payload, password) {
	const baseKey = await crypto.subtle.importKey(
		'raw',
		new TextEncoder().encode(password),
		'PBKDF2',
		false,
		['deriveKey']
	);
	const key = await crypto.subtle.deriveKey(
		{ name: 'PBKDF2', salt: payload.salt, iterations: payload.iterations, hash: 'SHA-256' },
		baseKey,
		{ name: 'AES-GCM', length: 256 },
		false,
		['decrypt']
	);
	const plainBuffer = await crypto.subtle.decrypt(
		{ name: 'AES-GCM', iv: payload.iv, tagLength: 128 },
		key,
		payload.ciphertext
	);
	return JSON.parse(new TextDecoder('utf-8').decode(plainBuffer));
}

// Allow only http(s), mailto and tel links (blocks javascript:, data:, etc.)
function sanitizeLinkUrl(url) {
	if (!url || typeof url !== 'string' || url.trim() === '') {
		return '';
	}
	try {
		const parsed = new URL(url.trim(), window.location.href);
		if (['http:', 'https:', 'mailto:', 'tel:'].includes(parsed.protocol)) {
			return parsed.href;
		}
	} catch (e) {
		// Invalid URL
	}
	return '';
}

// Initialize all password-protected blocks
function initPasswordProtection() {
	const blocks = document.querySelectorAll('.wp-block-telex-password-protected-content');
	
	for (const block of blocks) {
		const form = block.querySelector('.password-protected-content__form');
		const input = block.querySelector('.password-protected-content__input');
		const button = block.querySelector('.password-protected-content__button');
		const errorDiv = block.querySelector('.password-protected-content__error');
		const payloadBase64 = block.dataset.payload;
		
		if (!form || !payloadBase64) {
			console.warn('Password protected block missing required data:', block);
			continue;
		}
		
		form.addEventListener('submit', async function(e) {
			e.preventDefault();
			
			const password = input.value.trim();
			if (!password) {
				return;
			}
			
			// Disable form while processing
			button.disabled = true;
			const originalButtonText = button.textContent;
			button.textContent = '確認中...';
			
			if (errorDiv) {
				errorDiv.style.display = 'none';
			}
			
			try {
				// Decrypt (fails if the password is wrong)
				const data = await decryptPayload(parsePayload(payloadBase64), password);
				const content = typeof data.content === 'string' ? data.content : '';
				
				let linkUrl = '';
				let linkText = '';
				let linkTarget = '_self';
				if (data.link && typeof data.link === 'object') {
					linkUrl = typeof data.link.url === 'string' ? data.link.url : '';
					linkText = typeof data.link.text === 'string' ? data.link.text : '詳細を見る';
					linkTarget = data.link.target === '_blank' ? '_blank' : '_self';
				}
				
				// Build unlocked content (content is sanitized server-side with wp_kses_post)
				const unlocked = document.createElement('div');
				unlocked.className = 'password-protected-content__unlocked';
				const contentDiv = document.createElement('div');
				contentDiv.className = 'password-protected-content__content';
				contentDiv.innerHTML = content;
				unlocked.appendChild(contentDiv);
				
				// Add link button if URL is provided and uses a safe scheme
				const safeUrl = sanitizeLinkUrl(linkUrl);
				if (safeUrl) {
					const isBlank = linkTarget === '_blank';
					const linkWrap = document.createElement('div');
					linkWrap.className = 'password-protected-content__link';
					const anchor = document.createElement('a');
					anchor.href = safeUrl;
					anchor.className = 'password-protected-content__link-button';
					anchor.target = isBlank ? '_blank' : '_self';
					if (isBlank) {
						anchor.rel = 'noopener noreferrer';
					}
					const linkIcon = document.createElement('span');
					linkIcon.className = 'dashicon dashicons dashicons-admin-links';
					anchor.appendChild(linkIcon);
					anchor.appendChild(document.createTextNode(linkText || '詳細を見る'));
					if (isBlank) {
						const externalIcon = document.createElement('span');
						externalIcon.className = 'dashicon dashicons dashicons-external';
						anchor.appendChild(externalIcon);
					}
					linkWrap.appendChild(anchor);
					unlocked.appendChild(linkWrap);
				}
				
				block.replaceChildren(unlocked);
				block.classList.add('is-unlocked');
				
			} catch (error) {
				console.error('Password verification error:', error);
				
				// Show error
				if (errorDiv) {
					errorDiv.textContent = 'パスワードが正しくありません。';
					errorDiv.style.display = 'block';
				}
				
				// Re-enable form
				button.disabled = false;
				button.textContent = originalButtonText;
				input.value = '';
				input.focus();
			}
		});
	}
}

// Initialize on DOM ready
if (document.readyState === 'loading') {
	document.addEventListener('DOMContentLoaded', initPasswordProtection);
} else {
	// DOM is already ready
	initPasswordProtection();
}
})();

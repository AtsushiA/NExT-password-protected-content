(()=>{
/**
 * Client-side password protection with decryption
 */

// Hash password for verification
async function hashPassword(password) {
	const encoder = new TextEncoder();
	const data = encoder.encode(password);
	const hashBuffer = await crypto.subtle.digest('SHA-256', data);
	const hashArray = Array.from(new Uint8Array(hashBuffer));
	return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

// Decode base64 with UTF-8 support
function decodeBase64(base64) {
	try {
		// Validate base64 string
		if (!base64 || typeof base64 !== 'string') {
			throw new Error('Invalid base64 input');
		}
		
		// Clean the base64 string
		const cleanBase64 = base64.trim().replace(/\s/g, '');
		
		// Decode base64 to binary string
		const binaryString = atob(cleanBase64);
		
		// Convert binary string to byte array
		const bytes = new Uint8Array(binaryString.length);
		for (let i = 0; i < binaryString.length; i++) {
			bytes[i] = binaryString.charCodeAt(i);
		}
		
		// Decode UTF-8 bytes to string
		const decoder = new TextDecoder('utf-8');
		return decoder.decode(bytes);
	} catch (error) {
		console.error('Decode error:', error);
		throw new Error('コンテンツのデコードに失敗しました');
	}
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
		const contentBase64 = block.dataset.content;
		const passwordHash = block.dataset.passwordHash;
		const linkDataBase64 = block.dataset.linkData;
		
		if (!form || !contentBase64 || !passwordHash) {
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
				// Verify password by comparing hashes
				const inputHash = await hashPassword(password);
				
				if (inputHash !== passwordHash) {
					throw new Error('Invalid password');
				}
				
				// Password is correct, decode and show content
				const content = decodeBase64(contentBase64);
				
				if (!content) {
					throw new Error('Empty content');
				}
				
				// Decode link data if available
				let linkUrl = '';
				let linkText = '';
				let linkTarget = '_self';
				
				if (linkDataBase64 && linkDataBase64.trim() !== '') {
					try {
						const linkDataJson = decodeBase64(linkDataBase64);
						const linkData = JSON.parse(linkDataJson);
						linkUrl = linkData.url || '';
						linkText = linkData.text || '詳細を見る';
						linkTarget = linkData.target || '_self';
					} catch (linkError) {
						console.warn('Failed to decode link data:', linkError);
					}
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

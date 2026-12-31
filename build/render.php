<?php
/**
 * @see https://github.com/WordPress/gutenberg/blob/trunk/docs/reference-guides/block-api/block-metadata.md#render
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit; // Exit if accessed directly.
}

$password = isset($attributes['password']) ? $attributes['password'] : '';
$locked_message = isset($attributes['lockedMessage']) ? $attributes['lockedMessage'] : 'このコンテンツはパスワードで保護されています。';
$content = isset($attributes['content']) ? $attributes['content'] : '';
$link_url = isset($attributes['linkUrl']) ? esc_url_raw($attributes['linkUrl'], array('http', 'https', 'mailto', 'tel')) : '';
$link_text = isset($attributes['linkText']) ? sanitize_text_field($attributes['linkText']) : '詳細を見る';
$link_target = (isset($attributes['linkTarget']) && '_blank' === $attributes['linkTarget']) ? '_blank' : '_self';

// Encrypt content and link data with AES-256-GCM using a PBKDF2-derived key.
// Nothing readable (and no password hash) is placed in the HTML.
$encrypted_payload = '';
if ('' !== $password && ('' !== $content || '' !== $link_url)) {
	$plain = array(
		'content' => mb_convert_encoding(wp_kses_post($content), 'UTF-8', 'UTF-8'),
	);
	if ('' !== $link_url) {
		$plain['link'] = array(
			'url'    => $link_url,
			'text'   => $link_text,
			'target' => $link_target,
		);
	}
	$encrypted_payload = telex_password_protected_content_encrypt(wp_json_encode($plain), $password);
}

?>
<div <?php echo wp_kses_data( get_block_wrapper_attributes() ); ?>
	data-payload="<?php echo esc_attr($encrypted_payload); ?>">
	<div class="password-protected-content__locked">
		<div class="password-protected-content__icon">🔒</div>
		<div class="password-protected-content__message">
			<?php echo wp_kses_post($locked_message); ?>
		</div>
		<form class="password-protected-content__form">
			<input
				type="password"
				class="password-protected-content__input"
				placeholder="パスワードを入力"
				required
				autocomplete="off"
			/>
			<button type="submit" class="password-protected-content__button">
				確認
			</button>
		</form>
		<div class="password-protected-content__error" style="display: none;"></div>
	</div>
</div>

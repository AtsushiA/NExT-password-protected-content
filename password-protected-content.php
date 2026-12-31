<?php
/**
 * Plugin Name:       Password Protected Content
 * Description:       A secure block that allows you to password-protect content with client-side encryption, working even on static sites.
 * Version:           0.1.5
 * Requires at least: 6.1
 * Requires PHP:      7.4
 * Author:            WordPress Telex
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       password-protected-content
 *
 * @package TelexPasswordProtectedContent
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit; // Exit if accessed directly.
}

/**
 * Registers the block using the metadata loaded from the `block.json` file.
 * Behind the scenes, it registers also all assets so they can be enqueued
 * through the block editor in the corresponding context.
 *
 * @see https://developer.wordpress.org/reference/functions/register_block_type/
 */
function telex_password_protected_content_block_init() {
	register_block_type( __DIR__ . '/build/' );
}
add_action( 'init', 'telex_password_protected_content_block_init' );

/**
 * Number of PBKDF2-SHA256 iterations used to derive the encryption key.
 * Must match the value embedded in the payload (the browser reads it from there).
 */
define( 'TELEX_PPC_PBKDF2_ITERATIONS', 600000 );

/**
 * Returns a salt and PBKDF2-derived AES key for the given password.
 *
 * Key derivation is intentionally slow, so the result is cached in a transient
 * keyed by an HMAC of the password (the password itself is already stored in
 * post content, so caching the derived key adds no new exposure).
 *
 * @param string $password Password.
 * @return array{salt: string, key: string} Raw binary salt and key.
 */
function telex_password_protected_content_derive_key( $password ) {
	$cache_key = 'telex_ppc_' . substr( hash_hmac( 'sha256', $password . '|' . TELEX_PPC_PBKDF2_ITERATIONS, wp_salt( 'auth' ) ), 0, 40 );
	$cached    = get_transient( $cache_key );
	if ( is_array( $cached ) && isset( $cached['salt'], $cached['key'] ) ) {
		$salt = base64_decode( $cached['salt'], true );
		$key  = base64_decode( $cached['key'], true );
		if ( false !== $salt && false !== $key && 16 === strlen( $salt ) && 32 === strlen( $key ) ) {
			return array( 'salt' => $salt, 'key' => $key );
		}
	}

	$salt = random_bytes( 16 );
	$key  = hash_pbkdf2( 'sha256', $password, $salt, TELEX_PPC_PBKDF2_ITERATIONS, 32, true );
	set_transient(
		$cache_key,
		array(
			'salt' => base64_encode( $salt ),
			'key'  => base64_encode( $key ),
		),
		WEEK_IN_SECONDS
	);

	return array( 'salt' => $salt, 'key' => $key );
}

/**
 * Encrypts a UTF-8 string with AES-256-GCM using a key derived from the password.
 *
 * Returns a base64-encoded JSON payload that view.js decrypts with the Web Crypto API,
 * or an empty string when encryption is unavailable (fails closed: nothing is output).
 *
 * @param string $plaintext Plain text.
 * @param string $password  Password.
 * @return string
 */
function telex_password_protected_content_encrypt( $plaintext, $password ) {
	if ( ! is_string( $plaintext ) || '' === $password || ! function_exists( 'openssl_encrypt' ) ) {
		return '';
	}

	try {
		$derived = telex_password_protected_content_derive_key( $password );
		$iv      = random_bytes( 12 );
	} catch ( Exception $e ) {
		return '';
	}

	$tag        = '';
	$ciphertext = openssl_encrypt( $plaintext, 'aes-256-gcm', $derived['key'], OPENSSL_RAW_DATA, $iv, $tag, '', 16 );
	if ( false === $ciphertext ) {
		return '';
	}

	return base64_encode(
		wp_json_encode(
			array(
				'v' => 1,
				'i' => TELEX_PPC_PBKDF2_ITERATIONS,
				's' => base64_encode( $derived['salt'] ),
				'n' => base64_encode( $iv ),
				'c' => base64_encode( $ciphertext . $tag ),
			)
		)
	);
}

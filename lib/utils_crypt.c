// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * utils_crypt - cipher utilities for cryptsetup
 *
 * Copyright (C) 2004-2007 Clemens Fruhwirth <clemens@endorphin.org>
 * Copyright (C) 2009-2026 Red Hat, Inc. All rights reserved.
 * Copyright (C) 2009-2026 Milan Broz
 */

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>

#include "libcryptsetup.h"
#include "utils_crypt.h"

int crypt_str_to_int(const char *str, int *value)
{
	char *endptr;
	long l;

	if (!str || !value)
		return -EINVAL;

	errno = 0;
	l = strtol(str, &endptr, 10);

	if (endptr == str || *endptr || errno || l > INT_MAX || l < INT_MIN)
		return -EINVAL;

	*value = (int)l;
	return 0;
}

int crypt_parse_name_and_mode(const char *s, char *cipher, int *key_nums,
			      char *cipher_mode)
{
	if (!s || !cipher || !cipher_mode)
		return -EINVAL;

	if (sscanf(s, "%" MAX_CIPHER_LEN_STR "[^-]-%" MAX_CIPHER_LEN_STR "s",
		   cipher, cipher_mode) == 2) {
		if (!strncmp(cipher, "capi:", 5)) {
			/* CAPI must not use internal cipher driver names with dash */
			if (strchr(cipher_mode, ')'))
				return -EINVAL;
			if (key_nums)
				*key_nums = 1;
			return 0;
		}
		if (!strcmp(cipher_mode, "plain"))
			strcpy(cipher_mode, "cbc-plain");
		if (key_nums) {
			char *tmp = strchr(cipher, ':');
			if (tmp) {
				if (crypt_str_to_int(++tmp, key_nums) || !*key_nums)
					return -EINVAL;
			} else
				*key_nums = 1;
		}

		return 0;
	}

	/* Short version for "empty" cipher */
	if (!strcmp(s, "null") || !strcmp(s, "cipher_null")) {
		strcpy(cipher, "cipher_null");
		strcpy(cipher_mode, "ecb");
		if (key_nums)
			*key_nums = 0;
		return 0;
	}

	if (sscanf(s, "%" MAX_CIPHER_LEN_STR "[^-]", cipher) == 1) {
		if (!strncmp(cipher, "capi:", 5))
			strcpy(cipher_mode, "");
		else
			strcpy(cipher_mode, "cbc-plain");
		if (key_nums)
			*key_nums = 1;
		return 0;
	}

	return -EINVAL;
}

int crypt_parse_hash_integrity_mode(const char *s, char *integrity)
{
	char mode[MAX_CIPHER_LEN], hash[MAX_CIPHER_LEN];
	int r;

	if (!s || !integrity || strchr(s, '(') || strchr(s, ')'))
		return -EINVAL;

	r = sscanf(s, "%" MAX_CIPHER_LEN_STR "[^-]-%" MAX_CIPHER_LEN_STR "s", mode, hash);
	if (r == 2 && !isdigit(hash[0]))
		r = snprintf(integrity, MAX_CIPHER_LEN, "%s(%s)", mode, hash);
	else if (r == 2)
		r = snprintf(integrity, MAX_CIPHER_LEN, "%s-%s", mode, hash);
	else if (r == 1)
		r = snprintf(integrity, MAX_CIPHER_LEN, "%s", mode);
	else
		return -EINVAL;

	if (r < 0 || r >= MAX_CIPHER_LEN)
		return -EINVAL;

	return 0;
}

int crypt_parse_integrity_mode(const char *s, char *integrity,
			       int *integrity_key_size, int required_key_size)
{
	int ks = 0, r = 0;

	if (!s || !integrity)
		return -EINVAL;

	/* AEAD modes */
	if (!strcmp(s, "aead") ||
	    !strcmp(s, "poly1305") ||
	    !strcmp(s, "none")) {
		strncpy(integrity, s, MAX_CIPHER_LEN);
		ks = 0;
		if (required_key_size != ks)
			r = -EINVAL;
	} else if (!strcmp(s, "hmac-sha1")) {
		strncpy(integrity, "hmac(sha1)", MAX_CIPHER_LEN);
		ks = required_key_size ?: 20;
	} else if (!strcmp(s, "hmac-sha256")) {
		strncpy(integrity, "hmac(sha256)", MAX_CIPHER_LEN);
		ks = required_key_size ?: 32;
	} else if (!strcmp(s, "hmac-sha512")) {
		strncpy(integrity, "hmac(sha512)", MAX_CIPHER_LEN);
		ks = required_key_size ?: 64;
	} else if (!strcmp(s, "phmac-sha1")) {
		strncpy(integrity, "phmac(sha1)", MAX_CIPHER_LEN);
		ks = required_key_size;
		if (!required_key_size)
			r = -EINVAL;
	} else if (!strcmp(s, "phmac-sha256")) {
		strncpy(integrity, "phmac(sha256)", MAX_CIPHER_LEN);
		ks = required_key_size;
		if (!required_key_size)
			r = -EINVAL;
	} else if (!strcmp(s, "phmac-sha512")) {
		strncpy(integrity, "phmac(sha512)", MAX_CIPHER_LEN);
		ks = required_key_size;
		if (!required_key_size)
			r = -EINVAL;
	} else if (!strcmp(s, "cmac-aes")) {
		strncpy(integrity, "cmac(aes)", MAX_CIPHER_LEN);
		ks = 16;
		if (required_key_size && required_key_size != ks)
			r = -EINVAL;
	} else
		r = -EINVAL;

	if (integrity_key_size)
		*integrity_key_size = ks;

	return r;
}

int crypt_parse_pbkdf(const char *s, const char **pbkdf)
{
	const char *tmp = NULL;

	if (!s)
		return -EINVAL;

	if (!strcasecmp(s, CRYPT_KDF_PBKDF2))
		tmp = CRYPT_KDF_PBKDF2;
	else if (!strcasecmp(s, CRYPT_KDF_ARGON2I))
		tmp = CRYPT_KDF_ARGON2I;
	else if (!strcasecmp(s, CRYPT_KDF_ARGON2ID))
		tmp = CRYPT_KDF_ARGON2ID;

	if (!tmp)
		return -EINVAL;

	if (pbkdf)
		*pbkdf = tmp;

	return 0;
}

/*
 * Thanks Mikulas Patocka for these two char converting functions.
 *
 * This function is used to load cryptographic keys, so it is coded in such a
 * way that there are no conditions or memory accesses that depend on data.
 *
 * Explanation of the logic:
 * (ch - '9' - 1) is negative if ch <= '9'
 * ('0' - 1 - ch) is negative if ch >= '0'
 * we "and" these two values, so the result is negative if ch is in the range
 * '0' ... '9'
 * we are only interested in the sign, so we do a shift ">> 8"; note that right
 * shift of a negative value is implementation-defined, so we cast the
 * value to (unsigned) before the shift --- we have 0xffffff if ch is in
 * the range '0' ... '9', 0 otherwise
 * we "and" this value with (ch - '0' + 1) --- we have a value 1 ... 10 if ch is
 * in the range '0' ... '9', 0 otherwise
 * we add this value to -1 --- we have a value 0 ... 9 if ch is in the range '0'
 * ... '9', -1 otherwise
 * the next line is similar to the previous one, but we need to decode both
 * uppercase and lowercase letters, so we use (ch & 0xdf), which converts
 * lowercase to uppercase
 */
static int hex_to_bin(unsigned char ch)
{
	unsigned char cu = ch & 0xdf;
	return -1 +
		((ch - '0' +  1) & (unsigned)((ch - '9' - 1) & ('0' - 1 - ch)) >> 8) +
		((cu - 'A' + 11) & (unsigned)((cu - 'F' - 1) & ('A' - 1 - cu)) >> 8);
}

static char hex2asc(unsigned char c)
{
	return c + '0' + ((unsigned)(9 - c) >> 4 & 0x27);
}

ssize_t crypt_hex_to_bytes(const char *hex, char **result, int safe_alloc)
{
	char *bytes;
	size_t i, len;
	int bl, bh;

	if (!hex || !result)
		return -EINVAL;

	len = strlen(hex);
	if (len % 2)
		return -EINVAL;
	len /= 2;

	bytes = safe_alloc ? crypt_safe_alloc(len) : malloc(len);
	if (!bytes)
		return -ENOMEM;

	for (i = 0; i < len; i++) {
		bh = hex_to_bin(hex[i * 2]);
		bl = hex_to_bin(hex[i * 2 + 1]);
		if (bh == -1 || bl == -1) {
			safe_alloc ? crypt_safe_free(bytes) : free(bytes);
			return -EINVAL;
		}
		bytes[i] = (bh << 4) | bl;
	}
	*result = bytes;
	return i;
}

char *crypt_bytes_to_hex(size_t size, const char *bytes)
{
	unsigned i;
	char *hex;

	if (size && !bytes)
		return NULL;

	/* Alloc adds trailing \0 */
	if (size == 0)
		hex = crypt_safe_alloc(2);
	else
		hex = crypt_safe_alloc(size * 2 + 1);
	if (!hex)
		return NULL;

	if (size == 0)
		hex[0] = '-';
	else for (i = 0; i < size; i++) {
		hex[i * 2]     = hex2asc((const unsigned char)bytes[i] >> 4);
		hex[i * 2 + 1] = hex2asc((const unsigned char)bytes[i] & 0xf);
	}

	return hex;
}

void crypt_log_hex(struct crypt_device *cd,
		   const char *bytes, size_t size,
		   const char *sep, int numwrap, const char *wrapsep)
{
	unsigned i;

	for (i = 0; i < size; i++) {
		if (wrapsep && numwrap && i && !(i % numwrap))
			crypt_logf(cd, CRYPT_LOG_NORMAL, wrapsep);
		crypt_logf(cd, CRYPT_LOG_NORMAL, "%c%c%s",
			   hex2asc((const unsigned char)bytes[i] >> 4),
			   hex2asc((const unsigned char)bytes[i] & 0xf), sep);
	}
}

/*
 * Check that cipher_spec is the null cipher (following dm-crypt parsing).
 * The null cipher string in IV or IV options does not change the cipher.
 */
bool crypt_is_cipher_null(const char *cipher_spec)
{
	const char *p;
	size_t i, len;

	if (!cipher_spec)
		return false;

	/* cipher[:keycount]-mode-iv[:ivopts] */
	if (strncmp(cipher_spec, "capi:", 5)) {
		len = strcspn(cipher_spec, "-:");
		return (len == 11 && !strncmp(cipher_spec, "cipher_null", len)) ||
		       (len == 4 && !strncmp(cipher_spec, "null", len));
	}

	/* capi:spec-iv[:ivopts], IV options and IV are cut from the end */
	cipher_spec += 5;
	len = strlen(cipher_spec);
	if ((p = strrchr(cipher_spec, ':')))
		len = p - cipher_spec;
	for (i = len; i > 0; i--)
		if (cipher_spec[i - 1] == '-') {
			len = i - 1;
			break;
		}

	for (p = cipher_spec; (p = strstr(p, "cipher_null")); p++)
		if ((size_t)(p - cipher_spec) + 11 <= len)
			return true;

	return false;
}

/*
 * Validate cipher specification (valid characters, length)
 */
bool crypt_is_cipher_valid(const char *cipher_spec)
{
	unsigned char c;
	size_t len = 0;

	if (!cipher_spec || !*cipher_spec)
		return false;

	for (; *cipher_spec; cipher_spec++) {
		c = (unsigned char)*cipher_spec;

		if (++len >= MAX_CAPI_LEN)
			return false;

		if (c >= 'A' && c <= 'Z')
			continue;
		if (c >= 'a' && c <= 'z')
			continue;
		if (c >= '0' && c <= '9')
			continue;
		switch (c) {
		case '-':
		case '_':
		case '(':
		case ')':
		case ',':
		case ':':
			continue;
		}

		return false;
	}

	return true;
}

/*
 * Check if cipher_spec uses multikey (N == 1 is here multikey too)
 * "cipher:N-mode-iv[:ivopts]" or "capi:<spec>-lmk[:ivopts]"
 */
bool crypt_is_cipher_multikey(const char *cipher_spec)
{
	const char *ivopts;
	size_t len;

	if (!cipher_spec || !*cipher_spec)
		return false;

	if (strncmp(cipher_spec, "capi:", 5))
		return strcspn(cipher_spec, ":") < strcspn(cipher_spec, "-");

	cipher_spec += 5; /* "capi:" */
	ivopts = strrchr(cipher_spec, ':');
	len = ivopts ? (size_t)(ivopts - cipher_spec) : strlen(cipher_spec);

	/* "-lmk" means 64 keys */
	return len >= 4 && !strncmp(cipher_spec + len - 4, "-lmk", 4);
}

/*
 * Return size (in bytes) of the key part that dm-crypt does not use
 * as the cipher key. LRW mode uses the last 16 bytes as the tweak key.
 * TCW IV uses the IV seed (of the IV size) and 16 bytes for whitening.
 * If iv_size is 0 (unknown), the largest TCW IV seed (16 bytes) is used.
 * The specification is split to alphanumeric words as in
 * crypt_is_cipher_mode_unsupported(), names are case-sensitive in kernel.
 */
size_t crypt_cipher_mode_key_size(const char *cipher_spec, size_t iv_size)
{
	const char *word;
	size_t len, key_size = 0;

	/* Null cipher is always cipher_null-ecb */
	if (!cipher_spec || crypt_is_cipher_null(cipher_spec))
		return 0;

	for (word = cipher_spec; *word; word += len) {
		/* Skip separators */
		while (*word && !isalnum((unsigned char)*word))
			word++;

		len = 0;
		while (isalnum((unsigned char)word[len]))
			len++;

		if (len != 3)
			continue;

		if (!strncmp(word, "lrw", len))
			key_size += 16;
		else if (!strncmp(word, "tcw", len))
			key_size += (iv_size ?: 16) + 16;
	}

	return key_size;
}

/*
 * Cipher modes that are not supported (not safe for disk encryption).
 */
static const char *unsupported_cipher_modes[] = {
	"ctr",
	"xctr",
	"ecb",
	"cfb1",
	"cfb8",
	NULL
};

/*
 * Check if cipher_spec contains an unsupported mode
 * The specification is split to alphanumeric words and every word
 * is compared to the mode name (case-insensitive, userspace crypto
 * backends can accept upper-case names). This covers
 * "cipher-mode-iv", "capi:mode(cipher)-iv" and kernel driver names
 * like "capi:mode-cipher-driver-iv".
 */
bool crypt_is_cipher_mode_unsupported(const char *cipher_spec)
{
	const char *word;
	size_t len;
	unsigned int i;

	/* Null cipher is always cipher_null-ecb */
	if (!cipher_spec || crypt_is_cipher_null(cipher_spec))
		return false;

	for (word = cipher_spec; *word; word += len) {
		/* Skip separators */
		while (*word && !isalnum((unsigned char)*word))
			word++;

		len = 0;
		while (isalnum((unsigned char)word[len]))
			len++;

		for (i = 0; unsupported_cipher_modes[i]; i++)
			if (strlen(unsupported_cipher_modes[i]) == len &&
			    !strncasecmp(word, unsupported_cipher_modes[i], len))
				return true;
	}

	return false;
}

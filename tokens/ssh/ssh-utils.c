// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * ssh plugin utilities
 *
 * Copyright (C) 2016-2026 Milan Broz
 * Copyright (C) 2020-2026 Vojtech Trefny
 */

#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <libssh/libssh.h>
#include <libssh/sftp.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/socket.h>
#include <libcryptsetup.h>
#include "ssh-utils.h"
#include "../lib/nls.h"

#define KEYFILE_LENGTH_MAX 8192

int sshplugin_download_password(struct crypt_device *cd, ssh_session ssh,
	const char *path, char **password, size_t *password_len)
{
	char *pass = NULL;
	size_t pass_len;
	int r;
	sftp_attributes sftp_attr = NULL;
	sftp_session sftp = NULL;
	sftp_file file = NULL;

	sftp = sftp_new(ssh);
	if (!sftp) {
		crypt_log(cd, CRYPT_LOG_ERROR, _("Cannot create sftp session: "));
		r = SSH_FX_FAILURE;
		goto out;
	}

	r = sftp_init(sftp);
	if (r != SSH_OK) {
		crypt_log(cd, CRYPT_LOG_ERROR, _("Cannot init sftp session: "));
		goto out;
	}

	file = sftp_open(sftp, path, O_RDONLY, 0);
	if (!file) {
		crypt_log(cd, CRYPT_LOG_ERROR, _("Cannot open sftp session: "));
		r = SSH_FX_FAILURE;
		goto out;
	}

	sftp_attr = sftp_fstat(file);
	if (!sftp_attr) {
		crypt_log(cd, CRYPT_LOG_ERROR, _("Cannot stat sftp file: "));
		r = SSH_FX_FAILURE;
		goto out;
	}

	pass_len = sftp_attr->size > KEYFILE_LENGTH_MAX ? KEYFILE_LENGTH_MAX : sftp_attr->size;
	/* crypt_safe_alloc() fails for zero size, allocate one byte for empty remote key. */
	pass = crypt_safe_alloc(pass_len ?: 1);
	if (!pass) {
		crypt_log(cd, CRYPT_LOG_ERROR, _("Not enough memory.\n"));
		r = SSH_FX_FAILURE;
		goto out;
	}

	r = sftp_read(file, pass, pass_len);
	if (r < 0 || (size_t)r != pass_len) {
		crypt_log(cd, CRYPT_LOG_ERROR, _("Cannot read remote key: "));
		r = SSH_FX_FAILURE;
		goto out;
	}

	*password = pass;
	*password_len = pass_len;

	r = SSH_OK;
out:
	if (r != SSH_OK) {
		crypt_log(cd, CRYPT_LOG_ERROR, ssh_get_error(ssh));
		crypt_log(cd, CRYPT_LOG_ERROR, "\n");
		crypt_safe_free(pass);
	}

	if (sftp_attr)
		sftp_attributes_free(sftp_attr);

	if (file)
		sftp_close(file);
	if (sftp)
		sftp_free(sftp);
	return r == SSH_OK ? 0 : -EINVAL;
}

/*
 * The user name can come from (unauthenticated) LUKS2 token metadata
 * and libssh expands it (%r) in ProxyCommand and Match exec options
 * of the ssh client configuration, which are run by a shell.
 * Allow only a safe set of characters here.
 */
static int sshplugin_user_valid(const char *user)
{
	if (!user || !*user || *user == '-')
		return 0;

	return user[strspn(user, "abcdefghijklmnopqrstuvwxyz"
				 "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
				 "0123456789._-@")] == '\0';
}

static ssh_session sshplugin_session_new(struct crypt_device *cd, const char *host, const char *user)
{
	int r, port = 22;
	ssh_session ssh;

	ssh = ssh_new();
	if (!ssh)
		return NULL;

	/*
	 * libssh can keep a value it has just refused, never ignore errors.
	 * Set the user after the host, the host is parsed as [user@]host.
	 */
	r = ssh_options_set(ssh, SSH_OPTIONS_HOST, host);
	if (r == SSH_OK)
		r = ssh_options_set(ssh, SSH_OPTIONS_USER, user);
	if (r == SSH_OK)
		r = ssh_options_set(ssh, SSH_OPTIONS_PORT, &port);
	if (r != SSH_OK) {
		crypt_log(cd, CRYPT_LOG_ERROR, _("Cannot set SSH session options: "));
		crypt_log(cd, CRYPT_LOG_ERROR, ssh_get_error(ssh));
		crypt_log(cd, CRYPT_LOG_ERROR, "\n");
		ssh_free(ssh);
		return NULL;
	}

	return ssh;
}

#if HAVE_DECL_SSH_SESSION_IS_KNOWN_SERVER
/*
 * Check that the server has a known hosts entry without contacting it.
 *
 * The ssh client configuration can change the host name and known hosts
 * files. libssh applies it and expands the file names only inside
 * ssh_connect(). Run ssh_connect() over a local socket with closed peer
 * in a separate session, it processes all options and then fails with
 * no network activity. The known hosts lookup then uses the same host
 * name and files as the later check of the connected server.
 *
 * This check intentionally ignores StrictHostKeyChecking option.
 */
static int sshplugin_server_known(struct crypt_device *cd, const char *host, const char *user)
{
	int r, fds[2];
	socket_t fd;
	ssh_session ssh;

	ssh = sshplugin_session_new(cd, host, user);
	if (!ssh)
		return -EINVAL;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0) {
		ssh_free(ssh);
		return -EINVAL;
	}
	close(fds[1]);

	/* libssh closes the descriptor with the session */
	fd = fds[0];
	if (ssh_options_set(ssh, SSH_OPTIONS_FD, &fd) != SSH_OK) {
		close(fds[0]);
		ssh_free(ssh);
		return -EINVAL;
	}

	if (ssh_connect(ssh) == SSH_OK)
		r = -EINVAL;
	else if (ssh_session_has_known_hosts_entry(ssh) != SSH_KNOWN_HOSTS_OK) {
		crypt_log(cd, CRYPT_LOG_ERROR, _("Server not known: "));
		crypt_log(cd, CRYPT_LOG_ERROR, "\n");
		r = -ENOENT;
	} else
		r = 0;

	ssh_disconnect(ssh);
	ssh_free(ssh);

	return r;
}
#endif

ssh_session sshplugin_session_init(struct crypt_device *cd, const char *host, const char *user)
{
	if (!sshplugin_user_valid(user)) {
		crypt_log(cd, CRYPT_LOG_ERROR, _("Invalid SSH user name.\n"));
		return NULL;
	}

#if HAVE_DECL_SSH_SESSION_IS_KNOWN_SERVER
	/*
	 * The host can come from (unauthenticated) LUKS2 token metadata.
	 * Never contact a server that is not in known hosts.
	 */
	if (sshplugin_server_known(cd, host, user) < 0)
		return NULL;
#endif
	return sshplugin_session_new(cd, host, user);
}

int sshplugin_session_connect(struct crypt_device *cd, ssh_session ssh)
{
	int r;

	crypt_log(cd, CRYPT_LOG_NORMAL, "SSH token initiating ssh session.\n");

	r = ssh_connect(ssh);
	if (r != SSH_OK) {
		crypt_log(cd, CRYPT_LOG_ERROR, _("Connection failed: "));
		goto out;
	}

#if HAVE_DECL_SSH_SESSION_IS_KNOWN_SERVER
	r = ssh_session_is_known_server(ssh);
#else
	r = ssh_is_server_known(ssh);
#endif
	if (r != SSH_SERVER_KNOWN_OK) {
		crypt_log(cd, CRYPT_LOG_ERROR, _("Server not known: "));
		r = SSH_AUTH_ERROR;
		goto out;
	}

	r = SSH_OK;

	/* initialise list of authentication methods. yes, according to official libssh docs... */
	ssh_userauth_none(ssh, NULL);
out:
	if (r != SSH_OK) {
		crypt_log(cd, CRYPT_LOG_ERROR, ssh_get_error(ssh));
		crypt_log(cd, CRYPT_LOG_ERROR, "\n");
		ssh_disconnect(ssh);
	}

	return r == SSH_OK ? 0 : -EINVAL;
}

int sshplugin_public_key_auth(struct crypt_device *cd, ssh_session ssh, const ssh_key pkey)
{
	int r;

	crypt_log(cd, CRYPT_LOG_DEBUG, "Trying public key authentication method.\n");

	if (!(ssh_userauth_list(ssh, NULL) & SSH_AUTH_METHOD_PUBLICKEY)) {
		crypt_log(cd, CRYPT_LOG_ERROR, _("Public key auth method not allowed on host.\n"));
		return SSH_AUTH_ERROR;
	}

	r = ssh_userauth_try_publickey(ssh, NULL, pkey);
	if (r == SSH_AUTH_SUCCESS) {
		crypt_log(cd, CRYPT_LOG_DEBUG, "Public key method accepted.\n");
		r = ssh_userauth_publickey(ssh, NULL, pkey);
	}

	if (r != SSH_AUTH_SUCCESS) {
		crypt_log(cd, CRYPT_LOG_ERROR, _("Public key authentication error: "));
		crypt_log(cd, CRYPT_LOG_ERROR, ssh_get_error(ssh));
		crypt_log(cd, CRYPT_LOG_ERROR, "\n");
	}

	return r;
}

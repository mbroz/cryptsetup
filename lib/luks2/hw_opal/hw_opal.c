// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * OPAL utilities
 *
 * Copyright (C) 2022-2023 Luca Boccassi <bluca@debian.org>
 * Copyright (C) 2023-2026 Ondrej Kozina <okozina@redhat.com>
 * Copyright (C) 2024-2026 Milan Broz
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <assert.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/stat.h>
#if HAVE_SYS_SYSMACROS_H
# include <sys/sysmacros.h>     /* for major, minor */
#endif

#include "internal.h"
#include "libcryptsetup.h"
#include "luks2/hw_opal/hw_opal.h"
#include "utils_device_locking.h"

#if HAVE_HW_OPAL

#include <linux/sed-opal.h>
#include <linux/fs.h>

#ifndef IOC_OPAL_REACTIVATE_LSP

/*
 * Use following ioctl parameters and ioctl numbers
 * from kernel sed-opal interface where the SUM extensions
 * are implemented. If the current kernel (headers) does not
 * have these extensions we can detect it runtime and turn off
 * the SUM support. See kernel_opal_sum_supported() below.
 */

struct opal_lr_react {
	struct opal_key key;
	struct opal_key new_admin_key; /* Set new Admin1 PIN if key_len is > 0 */
	__u8 num_lrs; /*
		       * Configure selected ranges (from lr[]) in SUM.
		       * If num_lrs > 0 the 'entire_table' must be 0
		       */
	__u8 lr[OPAL_MAX_LRS];
	__u8 range_policy; /* Set RangePolicy parameter */
	__u8 entire_table; /* Set all locking objects in SUM */
	__u8 align[4]; /* Align to 8 byte boundary */
};

struct opal_sum_ranges {
	struct opal_key key;
	__u8 num_lrs;
	__u8 lr[OPAL_MAX_LRS];
	__u8 range_policy;
	__u8 align[5]; /* Align to 8 byte boundary */
};

#define IOC_OPAL_REACTIVATE_LSP     _IOW('p', 242, struct opal_lr_react)
#define IOC_OPAL_LR_SET_START_LEN   _IOW('p', 243, struct opal_user_lr_setup)
#define IOC_OPAL_ENABLE_DISABLE_LR  _IOW('p', 244, struct opal_user_lr_setup)
#define IOC_OPAL_GET_SUM_STATUS     _IOW('p', 245, struct opal_sum_ranges)

#endif

/*
 * The key array in struct opal_key is OPAL_KEY_MAX (256 bytes) long, but the
 * key_len member is __u8, max value 255, so OPAL_KEY_MAX would be truncated to empty key.
 */
#define OPAL_KEY_LEN_MAX UINT8_MAX
/* Never use OPAL_KEY_MAX in hw_opal.c again */
#undef OPAL_KEY_MAX

/* Error codes are defined in the specification:
 * TCG_Storage_Architecture_Core_Spec_v2.01_r1.00
 * Section 5.1.5: Method Status Codes
 * Names and values from table 166 */
typedef enum OpalStatus {
	OPAL_STATUS_SUCCESS = 0x00,
	OPAL_STATUS_NOT_AUTHORIZED = 0x01,
	OPAL_STATUS_OBSOLETE0 = 0x02, /* Undefined but possible return values are called 'obsolete' */
	OPAL_STATUS_SP_BUSY = 0x03,
	OPAL_STATUS_SP_FAILED = 0x04,
	OPAL_STATUS_SP_DISABLED = 0x05,
	OPAL_STATUS_SP_FROZEN = 0x06,
	OPAL_STATUS_NO_SESSIONS_AVAILABLE = 0x07,
	OPAL_STATUS_UNIQUENESS_CONFLICT = 0x08,
	OPAL_STATUS_INSUFFICIENT_SPACE = 0x09,
	OPAL_STATUS_INSUFFICIENT_ROWS = 0x0a,
	OPAL_STATUS_OBSOLETE1 = 0x0b, /* Undefined but possible return values are called 'obsolete' */
	OPAL_STATUS_INVALID_PARAMETER = 0x0c,
	OPAL_STATUS_OBSOLETE2 = 0x0d,
	OPAL_STATUS_OBSOLETE3 = 0x0e,
	OPAL_STATUS_TPER_MALFUNCTION = 0x0f,
	OPAL_STATUS_TRANSACTION_FAILURE = 0x10,
	OPAL_STATUS_RESPONSE_OVERFLOW = 0x11,
	OPAL_STATUS_AUTHORITY_LOCKED_OUT = 0x12,
	_OPAL_STATUS_MAX = 0x13,
} OpalStatus;

/*
 * Also defined in TCG Core spec Section 5.1.5 but
 * do not inflate the opal_status_table below
 */
#define  OPAL_STATUS_FAIL 0x3f

static const char* const opal_status_table[_OPAL_STATUS_MAX] = {
	[OPAL_STATUS_SUCCESS]               = "success",
	[OPAL_STATUS_NOT_AUTHORIZED]        = "not authorized",
	[OPAL_STATUS_OBSOLETE0]             = "obsolete (0x02)",
	[OPAL_STATUS_SP_BUSY]               = "SP busy",
	[OPAL_STATUS_SP_FAILED]             = "SP failed",
	[OPAL_STATUS_SP_DISABLED]           = "SP disabled",
	[OPAL_STATUS_SP_FROZEN]             = "SP frozen",
	[OPAL_STATUS_NO_SESSIONS_AVAILABLE] = "no sessions available",
	[OPAL_STATUS_UNIQUENESS_CONFLICT]   = "uniqueness conflict",
	[OPAL_STATUS_INSUFFICIENT_SPACE]    = "insufficient space",
	[OPAL_STATUS_INSUFFICIENT_ROWS]     = "insufficient rows",
	[OPAL_STATUS_OBSOLETE1]             = "obsolete (0x0b)",
	[OPAL_STATUS_INVALID_PARAMETER]     = "invalid parameter",
	[OPAL_STATUS_OBSOLETE2]             = "obsolete (0x0d)",
	[OPAL_STATUS_OBSOLETE3]             = "obsolete (0x0e)",
	[OPAL_STATUS_TPER_MALFUNCTION]      = "TPer malfunction",
	[OPAL_STATUS_TRANSACTION_FAILURE]   = "transaction failure",
	[OPAL_STATUS_RESPONSE_OVERFLOW]     = "response overflow",
	[OPAL_STATUS_AUTHORITY_LOCKED_OUT]  = "authority locked out",
};

static const char *opal_status_to_string(int t)
{
	if (t < 0)
		return strerror(-t);

	/* This will be checked upon 'Reactivate' method */
	if (t == OPAL_STATUS_FAIL)
		return "FAIL status";

	if (t >= _OPAL_STATUS_MAX)
		return "unknown error";

	return opal_status_table[t];
}

static const char *opal_ioctl_to_string(unsigned long rq)
{
	switch(rq) {
	case IOC_OPAL_DISCOVERY:       return "DISCOVERY";
	case IOC_OPAL_GET_STATUS:      return "GET_STATUS";
	case IOC_OPAL_GET_GEOMETRY:    return "GET_GEOMETRY";
	case IOC_OPAL_GET_LR_STATUS:   return "GET_LR_STATUS";
	case IOC_OPAL_TAKE_OWNERSHIP:  return "TAKE_OWNERSHIP";
	case IOC_OPAL_ACTIVATE_USR:    return "ACTIVATE_USR";
	case IOC_OPAL_ACTIVATE_LSP:    return "ACTIVATE_LSP";
	case IOC_OPAL_ERASE_LR:        return "ERASE_LR";
	case IOC_OPAL_SECURE_ERASE_LR: return "SECURE_ERASE_LR";
	case IOC_OPAL_ADD_USR_TO_LR:   return "ADD_USR_TO_LR";
	case IOC_OPAL_SET_PW:          return "SET_PW";
	case IOC_OPAL_LR_SETUP:        return "LR_SETUP";
	case IOC_OPAL_LOCK_UNLOCK:     return "LOCK_UNLOCK";
	case IOC_OPAL_SAVE:            return "SAVE";
	case IOC_OPAL_PSID_REVERT_TPR: return "PSID_REVERT_TPR";
	case IOC_OPAL_REACTIVATE_LSP:    return "REACTIVATE_LSP";
	case IOC_OPAL_LR_SET_START_LEN:  return "LR_SETUP_START_LENGTH";
	case IOC_OPAL_ENABLE_DISABLE_LR: return "LR_ENABLE_DISABLE";
	case IOC_OPAL_GET_SUM_STATUS:    return "GET_SUM_STATUS";
	}

	assert(false && "unknown OPAL ioctl");
	return NULL;
}

static void opal_ioctl_debug(struct crypt_device *cd,
				    unsigned long rq,
				    void *args,
				    bool post,
				    int ret)
{
	const char *cmd = opal_ioctl_to_string(rq);

	/* Discovery ioctl returns response size */
	if (ret < 0 || (ret && rq != IOC_OPAL_DISCOVERY)) {
		log_dbg(cd, "OPAL %s failed: %s", cmd, opal_status_to_string(ret));
		return;
	}

	if (post) switch(rq) {
	case IOC_OPAL_DISCOVERY: { /* OUT */
		log_dbg(cd, "OPAL %s", cmd);
		};
		break;
	case IOC_OPAL_GET_STATUS: { /* OUT */
		struct opal_status *st = args;
		log_dbg(cd, "OPAL %s: flags:%" PRIu32, cmd, st->flags);
		};
		break;
	case IOC_OPAL_GET_GEOMETRY: { /* OUT */
		struct opal_geometry *geo = args;
		log_dbg(cd, "OPAL %s: align:%" PRIu8 ", lb_size:%" PRIu32 ", gran:%" PRIu64 ", lowest_lba:%" PRIu64,
			cmd, geo->align, geo->logical_block_size, geo->alignment_granularity, geo->lowest_aligned_lba);
		};
		break;
	case IOC_OPAL_GET_LR_STATUS: { /* OUT */
		struct opal_lr_status *lrs = args;
		log_dbg(cd, "OPAL %s: sum:%" PRIu32 ", who:%" PRIu32 ", lr:%" PRIu8
			", start:%" PRIu64 ", length:%" PRIu64 ", rle:%" PRIu32 ", rwe:%" PRIu32 ", state:%" PRIu32,
			cmd, lrs->session.sum, lrs->session.who, lrs->session.opal_key.lr,
			lrs->range_start, lrs->range_length, lrs->RLE, lrs->WLE, lrs->l_state);
		};
		break;
	case IOC_OPAL_GET_SUM_STATUS: { /* OUT */
		struct opal_sum_ranges *sr = args;
		log_dbg(cd, "OPAL %s: lr_plcy: %" PRIu8 ", num_lrs:%" PRIu8 ", lr:"
			"%"PRIu8"|%"PRIu8"|%"PRIu8"|%"PRIu8"|%"PRIu8"|%"PRIu8"|%"PRIu8"|%"PRIu8"|%"PRIu8,
			cmd, sr->range_policy, sr->num_lrs,
			sr->lr[0], sr->lr[1], sr->lr[2], sr->lr[3], sr->lr[4],
			sr->lr[5], sr->lr[6], sr->lr[7], sr->lr[8]);
		};
		break;
	} else switch (rq) {
	case IOC_OPAL_TAKE_OWNERSHIP: { /* IN */
		log_dbg(cd, "OPAL %s", cmd);
		};
		break;
	case IOC_OPAL_ACTIVATE_USR: { /* IN */
		struct opal_session_info *ui = args;
		log_dbg(cd, "OPAL %s: sum:%" PRIu32 ", who:%" PRIu32 ", lr:%" PRIu8,
			cmd, ui->sum, ui->who, ui->opal_key.lr);
		};
		break;
	case IOC_OPAL_ACTIVATE_LSP: { /* IN */
		struct opal_lr_act *act = args;
		log_dbg(cd, "OPAL %s: k.lr:%" PRIu8 ", sum:%" PRIu32 ", num_lrs:%" PRIu8 ", lr:"
			"%"PRIu8"|%"PRIu8"|%"PRIu8"|%"PRIu8"|%"PRIu8"|%"PRIu8"|%"PRIu8"|%"PRIu8"|%"PRIu8,
			cmd, act->key.lr, act->sum, act->num_lrs,
			act->lr[0], act->lr[1], act->lr[2], act->lr[3], act->lr[4],
			act->lr[5], act->lr[6], act->lr[7], act->lr[8]);
		};
		break;
	case IOC_OPAL_ERASE_LR: { /* IN */
		struct opal_session_info *ui = args;
		log_dbg(cd, "OPAL %s: sum:%" PRIu32 ", who:%" PRIu32 ", lr:%" PRIu8,
			cmd, ui->sum, ui->who, ui->opal_key.lr);
		};
		break;
	case IOC_OPAL_SECURE_ERASE_LR: { /* IN */
		struct opal_session_info *ui = args;
		log_dbg(cd, "OPAL %s: sum:%" PRIu32 ", who:%" PRIu32 ", lr:%" PRIu8,
			cmd, ui->sum, ui->who, ui->opal_key.lr);
		};
		break;
	case IOC_OPAL_ADD_USR_TO_LR: { /* IN */
		struct opal_lock_unlock *lu = args;
		log_dbg(cd, "OPAL %s: sum:%" PRIu32 ", who:%" PRIu32 ", lr:%" PRIu8
			", l_state:%" PRIu32 ", flags:%" PRIu16,
			cmd, lu->session.sum, lu->session.who, lu->session.opal_key.lr,
			lu->l_state, lu->flags);
		};
		break;
	case IOC_OPAL_SET_PW: { /* IN */
		struct opal_new_pw *pw = args;
		log_dbg(cd, "OPAL %s: sum:%" PRIu32 ", who:%" PRIu32 ", lr:%" PRIu8,
			cmd, pw->session.sum, pw->session.who, pw->session.opal_key.lr);
		};
		break;
	case IOC_OPAL_LR_SETUP: { /* IN */
		struct opal_user_lr_setup *lrs = args;
		log_dbg(cd, "OPAL %s: sum:%" PRIu32 ", who:%" PRIu32 ", lr:%" PRIu8
			", start:%" PRIu64 ", length:%" PRIu64 ", rle:%" PRIu32 ", rwe:%" PRIu32,
			cmd, lrs->session.sum, lrs->session.who, lrs->session.opal_key.lr,
			lrs->range_start, lrs->range_length, lrs->RLE, lrs->WLE);
		};
		break;
	case IOC_OPAL_LOCK_UNLOCK: { /* IN */
		struct opal_lock_unlock *lu = args;
		log_dbg(cd, "OPAL %s: sum:%" PRIu32 ", who:%" PRIu32 ", lr:%" PRIu8
			", l_state:%" PRIu32 ", flags:%" PRIu16,
			cmd, lu->session.sum, lu->session.who, lu->session.opal_key.lr,
			lu->l_state, lu->flags);
		};
		break;
	case IOC_OPAL_SAVE: { /* IN */
		struct opal_lock_unlock *lu = args;
		log_dbg(cd, "OPAL %s: sum:%" PRIu32 ", who:%" PRIu32 ", lr:%" PRIu8
			", l_state:%" PRIu32 ", flags:%" PRIu16,
			cmd, lu->session.sum, lu->session.who, lu->session.opal_key.lr,
			lu->l_state, lu->flags);
		};
		break;
	case IOC_OPAL_PSID_REVERT_TPR: { /* IN */
		struct opal_key *key = args;
		log_dbg(cd, "OPAL %s: lr:%" PRIu8,
			cmd, key->lr);
		};
		break;
	case IOC_OPAL_REACTIVATE_LSP: { /* IN */
		struct opal_lr_react *act = args;
		log_dbg(cd, "OPAL %s: new_admin_key:%" PRIu8 ", lck_table:%" PRIu8 ", lr_plcy:%" PRIu8
			", num_lrs:%" PRIu8 ", lr:"
			"%"PRIu8"|%"PRIu8"|%"PRIu8"|%"PRIu8"|%"PRIu8"|%"PRIu8"|%"PRIu8"|%"PRIu8"|%"PRIu8,
			cmd, act->new_admin_key.key_len != 0, act->entire_table, act->range_policy,
			act->num_lrs, act->lr[0], act->lr[1], act->lr[2], act->lr[3], act->lr[4],
			act->lr[5], act->lr[6], act->lr[7], act->lr[8]);
		};
		break;
	case IOC_OPAL_LR_SET_START_LEN: { /* IN */
		struct opal_user_lr_setup *lrs = args;
		log_dbg(cd, "OPAL %s: sum:%" PRIu32 ", who:%" PRIu32 ", lr:%" PRIu8
			", start:%" PRIu64 ", length:%" PRIu64,
			cmd, lrs->session.sum, lrs->session.who, lrs->session.opal_key.lr,
			lrs->range_start, lrs->range_length);
		};
		break;
	case IOC_OPAL_ENABLE_DISABLE_LR: { /* IN */
		struct opal_user_lr_setup *lrs = args;
		log_dbg(cd, "OPAL %s: sum:%" PRIu32 ", who:%" PRIu32 ", lr:%" PRIu8
			", rle:%" PRIu32 ", rwe:%" PRIu32,
			cmd, lrs->session.sum, lrs->session.who, lrs->session.opal_key.lr,
			lrs->RLE, lrs->WLE);
		};
		break;
	case IOC_OPAL_GET_SUM_STATUS: { /* IN */
		log_dbg(cd, "OPAL %s", cmd);
		};
		break;
	}
}

static int opal_ioctl(struct crypt_device *cd, int fd, unsigned long rq, void *args)
{
	int r;

	opal_ioctl_debug(cd, rq, args, false, 0);
	r = ioctl(fd, rq, args);
	if (r < 0)
		r = -errno;
	opal_ioctl_debug(cd, rq, args, true, r);

	return r;
}

static int opal_geometry_fd(struct crypt_device *cd,
			    int fd,
			    bool *ret_align,
			    uint32_t *ret_block_size,
			    uint64_t *ret_alignment_granularity_blocks,
			    uint64_t *ret_lowest_lba_blocks)
{
	int r;
	struct opal_geometry geo;

	assert(fd >= 0);

	r = opal_ioctl(cd, fd, IOC_OPAL_GET_GEOMETRY, &geo);
	if (r != OPAL_STATUS_SUCCESS)
		return r;

	if (ret_align)
		*ret_align = (geo.align == 1);
	if (ret_block_size)
		*ret_block_size = geo.logical_block_size;
	if (ret_alignment_granularity_blocks)
		*ret_alignment_granularity_blocks = geo.alignment_granularity;
	if (ret_lowest_lba_blocks)
		*ret_lowest_lba_blocks = geo.lowest_aligned_lba;

	return r;
}

/* Locking range attributes are checked in the session (user or Admin1) provided by caller */
static int opal_range_check_attributes_session_fd(struct crypt_device *cd,
	int fd,
	const struct opal_session_info *session,
	const uint64_t *check_offset_sectors,
	const uint64_t *check_length_sectors,
	bool *check_read_locked,
	bool *check_write_locked,
	bool *ret_read_locked,
	bool *ret_write_locked)
{
	int r;
	struct opal_lr_status *lrs;
	int device_block_bytes;
	uint32_t segment_number, opal_block_bytes = 0;
	uint64_t offset, length;
	bool read_locked, write_locked;

	assert(fd >= 0);
	assert(cd);
	assert(session);

	segment_number = session->opal_key.lr;

	r = opal_geometry_fd(cd, fd, NULL, &opal_block_bytes, NULL, NULL);
	if (r != OPAL_STATUS_SUCCESS)
		return -EINVAL;

	/* Keep this as warning only */
	if (ioctl(fd, BLKSSZGET, &device_block_bytes) < 0 ||
	    (uint32_t)device_block_bytes != opal_block_bytes)
		log_err(cd, _("Bogus OPAL logical block size differs from device block size."));

	lrs = crypt_safe_alloc(sizeof(*lrs));
	if (!lrs)
		return -ENOMEM;

	/* Session contains key, do not use struct assignment (stack copy) */
	crypt_safe_memcpy(&lrs->session, session, sizeof(*session));

	r = opal_ioctl(cd, fd, IOC_OPAL_GET_LR_STATUS, lrs);
	if (r != OPAL_STATUS_SUCCESS) {
		log_dbg(cd, "Failed to get locking range status on device '%s'.",
			crypt_get_device_name(cd));
		r = -EINVAL;
		goto out;
	}

	r = 0;

	if (check_offset_sectors) {
		offset = lrs->range_start * opal_block_bytes / SECTOR_SIZE;
		if (offset != *check_offset_sectors) {
			log_err(cd, _("OPAL range %d offset %" PRIu64 " does not match expected values %" PRIu64 "."),
				segment_number, offset, *check_offset_sectors);
			r = -EINVAL;
		}
	}

	if (check_length_sectors) {
		length = lrs->range_length * opal_block_bytes / SECTOR_SIZE;
		if (length != *check_length_sectors) {
			log_err(cd, _("OPAL range %d length %" PRIu64" does not match device length %" PRIu64 "."),
				segment_number, length, *check_length_sectors);
			r = -EINVAL;
		}
	}

	if (!lrs->RLE || !lrs->WLE) {
		log_err(cd, _("OPAL range %d locking is disabled."), segment_number);
		r = -EINVAL;
	}

	read_locked = (lrs->l_state == OPAL_LK);
	write_locked = !!(lrs->l_state & (OPAL_RO | OPAL_LK));

	if (check_read_locked && (read_locked != *check_read_locked)) {
		log_dbg(cd, "OPAL range %d read lock is %slocked.",
			segment_number, *check_read_locked ? "" : "not ");
		log_err(cd, _("Unexpected OPAL range %d lock state."), segment_number);
		r = -EINVAL;
	}

	if (check_write_locked && (write_locked != *check_write_locked)) {
		log_dbg(cd, "OPAL range %d write lock is %slocked.",
			segment_number, *check_write_locked ? "" : "not ");
		log_err(cd, _("Unexpected OPAL range %d lock state."), segment_number);
		r = -EINVAL;
	}

	if (ret_read_locked)
		*ret_read_locked = read_locked;
	if (ret_write_locked)
		*ret_write_locked = write_locked;
out:
	crypt_safe_free(lrs);

	return r;
}

static int opal_range_check_attributes_fd(struct crypt_device *cd,
	int fd,
	uint32_t segment_number,
	const struct volume_key *vk,
	const uint64_t *check_offset_sectors,
	const uint64_t *check_length_sectors,
	bool *check_read_locked,
	bool *check_write_locked,
	bool *ret_read_locked,
	bool *ret_write_locked)
{
	int r;
	struct opal_session_info *user_session;

	assert(vk);
	assert(crypt_volume_key_length(vk) <= OPAL_KEY_LEN_MAX);

	user_session = crypt_safe_alloc(sizeof(*user_session));
	if (!user_session)
		return -ENOMEM;

	*user_session = (struct opal_session_info) {
		.who = segment_number + 1,
		.opal_key = {
			.key_len = crypt_volume_key_length(vk),
			.lr = segment_number
		}
	};
	crypt_safe_memcpy(user_session->opal_key.key, crypt_volume_key_get_key(vk),
			  crypt_volume_key_length(vk));

	r = opal_range_check_attributes_session_fd(cd, fd, user_session,
						   check_offset_sectors, check_length_sectors,
						   check_read_locked, check_write_locked,
						   ret_read_locked, ret_write_locked);

	crypt_safe_free(user_session);

	return r;
}

static int opal_query_status_fd(struct crypt_device *cd, int fd, unsigned expected)
{
	struct opal_status st = { };
	int r = opal_ioctl(cd, fd, IOC_OPAL_GET_STATUS, &st);

	return r < 0 ? -EINVAL : (st.flags & expected) ? 1 : 0;
}

static int opal_query_status(struct crypt_device *cd, struct device *dev, unsigned expected)
{
	int fd;

	assert(cd);
	assert(dev);

	fd = device_open(cd, dev, O_RDONLY);
	if (fd < 0)
		return -EIO;

	return opal_query_status_fd(cd, fd, expected);
}

static int opal_enabled(struct crypt_device *cd, struct device *dev)
{
	return opal_query_status(cd, dev, OPAL_FL_LOCKING_ENABLED);
}

/* fd contains open descriptor for a device with SUM support advertised */
static int kernel_opal_sum_supported(struct crypt_device *cd, int fd)
{
	static int kernel_sum_supported = 0;
	static bool checked = false;

	int r;
	struct opal_sum_ranges sum_ranges_anybody = {};

	if (!checked) {
		/*
		 * Check only if kernel recognizes IOC_OPAL_GET_SUM_STATUS ioctl number.
		 * Irrelevant what OPAL2 sub-system eventually returned.
		 */
		r = opal_ioctl(cd, fd, IOC_OPAL_GET_SUM_STATUS, &sum_ranges_anybody);
		if (r >= 0)
			kernel_sum_supported = 1;

		checked = true;
	}

	return kernel_sum_supported;
}

static int opal_sum_supported(struct crypt_device *cd, struct device *dev)
{
	int r, fd;

	fd = device_open(cd, dev, O_RDONLY);
	if (fd < 0)
		return -EIO;

	/* check if kernel recognizes the device as SUM capable */
	r = opal_query_status_fd(cd, fd, OPAL_FL_SUM_SUPPORTED);
	if (r < 0)
		return r;

	if (r) {
		/* device declared SUM support, now check if kernel supports necessary
		 * ioctl numbers/structures added post original sed-opal interface */
		r = kernel_opal_sum_supported(cd, fd);
	}

	return r;
}

static int opal_get_sum_ranges_anybody(struct crypt_device *cd, int fd, struct opal_sum_ranges *r_sum_ranges)
{
	int r;

	assert(r_sum_ranges);

	r = opal_ioctl(cd, fd, IOC_OPAL_GET_SUM_STATUS, r_sum_ranges);
	if (r < 0)
		return -EINVAL;
	if (r == OPAL_STATUS_NOT_AUTHORIZED) {
		log_dbg(cd, "Can not read Locking table info as Anybody authority. Retry with Admin1");
		return -EPERM;
	}
	if (r != OPAL_STATUS_SUCCESS) {
		log_dbg(cd, "Failed to get SUM ranges status on OPAL device '%s': %s",
			crypt_get_device_name(cd), opal_status_to_string(r));
		return -EINVAL;
	}

	return 0;
}

static int opal_verify_sum_deactivated(struct crypt_device *cd, int fd)
{
	int r;
	struct opal_sum_ranges sum_ranges = {};

	r = opal_get_sum_ranges_anybody(cd, fd, &sum_ranges);
	if (r)
		return r;

	return sum_ranges.num_lrs != 0;
}

static int opal_verify_sum_activated(struct crypt_device *cd, int fd, bool admin_range_policy)
{
	int i, j, r;
	struct opal_sum_ranges sum_ranges = {};

	r = opal_get_sum_ranges_anybody(cd, fd, &sum_ranges);
	if (r)
		return r;

	if (admin_range_policy != (sum_ranges.range_policy > 0)) {
		log_dbg(cd, "OPAL device did not set range policy flag correctly.");
		return 1;
	}

	if (sum_ranges.num_lrs != 8) {
		log_dbg(cd, "OPAL device reports unexpected SUM ranges count.");
		return 1;
	}

	for (i = 1; i < 9; i++) {
		for (j = 0; j < sum_ranges.num_lrs; j++) {
			if (i == sum_ranges.lr[j])
				break;
		}
		if (j >= sum_ranges.num_lrs) {
			log_dbg(cd, "Locking range %u not set for SUM.", i);
			return 1;
		}
	}

	return 0;
}

/* Returns:
 * 	- zero on success
 * 	- negative errno on unrecoverable error
 * 	- value > 0 if device did not conform with requested operation (i.e.: did not
 * 	  set range policy correctly)
 */
static int opal_sum_reactivate(struct crypt_device *cd, int fd, struct opal_lr_react *reactivate)
{
	int r;

	assert(reactivate);

	r = opal_ioctl(cd, fd, IOC_OPAL_REACTIVATE_LSP, reactivate);
	if (r < 0)
		return -EINVAL;
	if (r == OPAL_STATUS_FAIL)
		log_dbg(cd, "Failed to reactivate in SUM. There is at least one locking range enabled.");
	if (r != OPAL_STATUS_SUCCESS) {
		log_dbg(cd, "Failed to reactivate OPAL device '%s': %s",
			crypt_get_device_name(cd), opal_status_to_string(r));
		return -EINVAL;
	}

	if (reactivate->num_lrs) {
		r = opal_verify_sum_activated(cd, fd, reactivate->range_policy > 0);
		if (r < 0) {
			/*
			 * GET_SUM_STATUS ioctl failed with unexpected error after successful
			 * REACTIVATE invocation. There nothing we can do about it.
			 */
			log_err(cd, _("The device declared support for OPAL Single User Mode (SUM) but behaved unexpectedly."));
			log_err(cd, _("Revert device to factory settings and try to format with --disable-sum option."));
		}
		return r;
	}

	return opal_verify_sum_deactivated(cd, fd);
}

static int opal_sum_setup(struct crypt_device *cd, int fd, const void *admin_key,
			  size_t admin_key_len)
{
	int r;
	struct opal_lr_react *reactivate = crypt_safe_alloc(sizeof(*reactivate));

	if (!reactivate)
		return -ENOMEM;

	*reactivate = (struct opal_lr_react) {
		.key = {
			.key_len = admin_key_len,
		},
		.num_lrs = 8,
		.lr = { 1, 2, 3, 4, 5, 6, 7, 8 },
		.range_policy = 1,
	};
	crypt_safe_memcpy(reactivate->key.key, admin_key, admin_key_len);

	/*
	 * By default we Reactivate device with SUM enabled and RangeStartLengthPolicy
	 * flag set to 1. But some devices do not conform with SUM feature standard
	 * and do not set attributes in accord with the request...
	 */
	r = opal_sum_reactivate(cd, fd, reactivate);
	if (r > 0) {
		/* ... so, retry again with range RangeStartLengthPolicy disabled... */
		reactivate->range_policy = 0;
		r = opal_sum_reactivate(cd, fd, reactivate);
	}
	if (r > 0) {
		/* ... or disable SUM completely */
		reactivate->num_lrs = 0;
		memset(reactivate->lr, 0, sizeof(reactivate->lr));
		r = opal_sum_reactivate(cd, fd, reactivate);
	}

	crypt_safe_free(reactivate);

	return r > 0 ? -EINVAL : r;
}

static crypt_hw_opal_feature_state opal_segment_in_sum(uint32_t segment_number, const struct opal_sum_ranges *sranges)
{
	int i;

	assert(sranges);

	for (i = 0; i < sranges->num_lrs ; i++) {
		if (sranges->lr[i] == segment_number)
			return CRYPT_HW_OPAL_FEATURE_ENABLED;
	}

	return CRYPT_HW_OPAL_FEATURE_DISABLED;
}

static int opal_get_sum_status_anybody(struct crypt_device *cd, int fd, uint32_t segment_number,
				       uint8_t *r_policy, uint8_t *r_segment_in_sum)
{
	int r;
	struct opal_sum_ranges sum_ranges = {};

	r = opal_get_sum_ranges_anybody(cd, fd, &sum_ranges);
	if (r < 0)
		return r;

	if (r_segment_in_sum)
		*r_segment_in_sum = opal_segment_in_sum(segment_number, &sum_ranges);

	if (r_policy)
		*r_policy = sum_ranges.range_policy;

	return 0;
}

static int opal_sum_range_start_length(struct crypt_device *cd, int fd,
				       struct opal_user_lr_setup *setup)
{
	int r;

	assert(setup);

	r = opal_ioctl(cd, fd, IOC_OPAL_LR_SET_START_LEN, setup);
	if (r < 0)
		return -EINVAL;
	if (r != OPAL_STATUS_SUCCESS) {
		log_dbg(cd, "Failed to setup locking range of length %llu at offset %llu on OPAL device '%s': %s",
			setup->range_length, setup->range_start, crypt_get_device_name(cd),
			opal_status_to_string(r));
		r = -EINVAL;
	}

	return r;
}

static int opal_sum_range_enable(struct crypt_device *cd, int fd,
				 struct opal_user_lr_setup *setup)
{
	int r;

	assert(setup);

	r = opal_ioctl(cd, fd, IOC_OPAL_ENABLE_DISABLE_LR, setup);
	if (r < 0)
		return -EINVAL;
	if (r != OPAL_STATUS_SUCCESS) {
		log_dbg(cd, "Failed to enable locking range on OPAL device '%s': %s",
			crypt_get_device_name(cd), opal_status_to_string(r));
		r = -EINVAL;
	}

	return r;
}

static int opal_activate_lsp(struct crypt_device *cd, int fd, uint32_t sum,
			     const void *admin_key, size_t admin_key_len,
			     uint8_t *r_range_policy, uint8_t *r_segment_in_sum)
{
	int r;
	struct opal_lr_act *activate = crypt_safe_alloc(sizeof(*activate));
	uint8_t range_policy = 0, segment_in_sum = 0;

	assert(r_range_policy);
	assert(r_segment_in_sum);

	if (!activate)
		return -ENOMEM;

	*activate = (struct opal_lr_act) {
		.key = {
			.key_len = admin_key_len,
		},
		/* useless but due to kernel bug it requires (num_lrs > 0 && num_lrs <= 9) */
		.num_lrs = 1,
	};
	crypt_safe_memcpy(activate->key.key, admin_key, admin_key_len);

	r = opal_ioctl(cd, fd, IOC_OPAL_TAKE_OWNERSHIP, &activate->key);
	if (r < 0) {
		r = -ENOTSUP;
		log_dbg(cd, "OPAL not supported on this kernel version, refusing.");
		goto out;
	}
	if (r == OPAL_STATUS_NOT_AUTHORIZED) /* We'll try again with a different key. */ {
		r = -EPERM;
		log_dbg(cd, "Failed to take ownership of OPAL device '%s': permission denied",
			crypt_get_device_name(cd));
		goto out;
	}
	if (r != OPAL_STATUS_SUCCESS) {
		log_dbg(cd, "Failed to take ownership of OPAL device '%s': %s",
			crypt_get_device_name(cd), opal_status_to_string(r));
		r = -EINVAL;
		goto out;
	}

	r = opal_ioctl(cd, fd, IOC_OPAL_ACTIVATE_LSP, activate);
	if (r < 0)
		goto out;
	if (r != OPAL_STATUS_SUCCESS) {
		log_dbg(cd, "Failed to activate OPAL device '%s': %s",
			crypt_get_device_name(cd), opal_status_to_string(r));
		r = -EINVAL;
		goto out;
	}

	/*
	 * We can not activate LSP directly in SUM since kernel does
	 * not support setting range policy in 'Activate' directly
	 * in sed-opal iface.
	 *
	 * Some devices does not support SUM correctly. We have to
	 * check if the device has set SUM parameters accordingly.
	 *
	 * If not we drop the RangePolicy flag first. If it does not
	 * help we disable the SUM via Reactivate completely.
	 */
	if (sum) {
		r = opal_sum_setup(cd, fd, admin_key, admin_key_len);
		if (!r) /* check the actual SUM state */
			r = opal_get_sum_status_anybody(cd, fd, 1, &range_policy, &segment_in_sum);
		if (r < 0)
			goto out;
	}

	*r_range_policy = range_policy;
	*r_segment_in_sum = segment_in_sum;
out:
	crypt_safe_free(activate);

	return r;
}

static int opal_reuse_active_lsp(struct crypt_device *cd, int fd, uint32_t sum,
			   uint32_t segment_number,
			   const void *admin_key, size_t admin_key_len,
			   uint8_t *r_range_policy, uint8_t *r_segment_in_sum)
{
	int r;
	uint8_t range_policy = 0, segment_in_sum = 0;
	struct opal_session_info *user_session = crypt_safe_alloc(sizeof(*user_session));

	assert(r_range_policy);
	assert(r_segment_in_sum);

	if (!user_session)
		return -ENOMEM;

	*user_session = (struct opal_session_info) {
		.who = OPAL_ADMIN1, /* irrelevant in SUM */
		.opal_key = {
			.lr = segment_number,
			.key_len = admin_key_len,
		},
	};

	if (sum) {
		/* If device supports SUM let's get list of SUM enabled LRs */
		r = opal_get_sum_status_anybody(cd, fd, segment_number, &range_policy, &segment_in_sum);
		if (r < 0)
			goto out;
	}

	/* If it is already enabled, wipe the locking range first */
	crypt_safe_memcpy(user_session->opal_key.key, admin_key, admin_key_len);

	if (segment_in_sum) {
		/* If segment is already in SUM we need to call Erase method */
		r = opal_ioctl(cd, fd, IOC_OPAL_ERASE_LR, user_session);
		if (r > OPAL_STATUS_SUCCESS)
			log_dbg(cd, "Failed to erase SUM OPAL locking range %u on device '%s': %s",
				segment_number, crypt_get_device_name(cd), opal_status_to_string(r));
	} else {
		r = opal_ioctl(cd, fd, IOC_OPAL_SECURE_ERASE_LR, user_session);
		if (r > OPAL_STATUS_SUCCESS)
			log_dbg(cd, "Failed to reset (secure erase) OPAL locking range %u on device '%s': %s",
				segment_number, crypt_get_device_name(cd), opal_status_to_string(r));
	}

	if (r != OPAL_STATUS_SUCCESS) {
		r = -EINVAL;
		goto out;
	}

	*r_range_policy = range_policy;
	*r_segment_in_sum = segment_in_sum;
out:
	crypt_safe_free(user_session);

	return r;
}

static int opal_setup_range(struct crypt_device *cd, int fd, uint32_t segment_in_sum,
			    uint32_t range_policy, uint32_t segment_number,
			    uint64_t range_start_blocks, uint64_t range_length_blocks,
			    const struct volume_key *user_vk, const void *admin_key,
			    size_t admin_key_len)
{
	int r;
	struct opal_user_lr_setup *setup = crypt_safe_alloc(sizeof(*setup));

	if (!setup)
		return -ENOMEM;

	*setup = (struct opal_user_lr_setup) {
		.range_start = range_start_blocks,
		.range_length = range_length_blocks,
		/* Some drives do not enable Locking Ranges on setup. This have some
		 * interesting consequences: Lock command called later below will pass,
		 * but locking range will _not_ be locked at all.
		 */
		.RLE = 1,
		.WLE = 1,
		.session = {
			.who = OPAL_ADMIN1,
			.opal_key = {
				.key_len = admin_key_len,
				.lr = segment_number,
			},
		},
	};

	crypt_safe_memcpy(setup->session.opal_key.key, admin_key, admin_key_len);

	/*
	 * In SUM if PolicyRange is set to 1, Admin1 authority remains
	 * in control of each individual locking range offset and length attributes.
	 * But the User authority associated with the locking range is still
	 * the sole owner of RLE, WLE and Lock/Unlock permissions. Therefore,
	 * the Admin1 credentials are used to setup Offset and Length
	 * only and User credentias are used for enabling RLE and WLE
	 * fields.
	 */
	if (segment_in_sum && range_policy) {
		r = opal_sum_range_start_length(cd, fd, setup);
		if (r < 0) {
			/*
			 * Device advertises PolicyRange flag but does not allow Admin1 to
			 * setup SUM locking range offset and length. It's broken.
			 */
			log_err(cd, _("The device declared support for OPAL Single User Mode (SUM) but behaved unexpectedly."));
			log_err(cd, _("Revert device to factory settings and try to format with --disable-sum option."));
			goto out;
		}
	}

	if (segment_in_sum) {
		/* Switch to User credentials for the remaining method calls*/
		setup->session = (struct opal_session_info) {
			.sum = 1,
			.opal_key = {
				.key_len = crypt_volume_key_length(user_vk),
				.lr = segment_number
			}
		};
		crypt_safe_memcpy(setup->session.opal_key.key, crypt_volume_key_get_key(user_vk),
				  crypt_volume_key_length(user_vk));
	}

	if (segment_in_sum && range_policy) {
		/* Enable the Locking Range in SUM */
		r = opal_sum_range_enable(cd, fd, setup);
	} else {
		/* Set the LR in single step since the RangePolicy flag is not set */
		r = opal_ioctl(cd, fd, IOC_OPAL_LR_SETUP, setup);
		if (r < 0)
			goto out;
		if (r != OPAL_STATUS_SUCCESS) {
			log_dbg(cd, "Failed to setup locking range of length %llu at offset %llu on OPAL device '%s': %s",
				setup->range_length, setup->range_start, crypt_get_device_name(cd),
				opal_status_to_string(r));
			r = -EINVAL;
		}
	}
out:
	crypt_safe_free(setup);

	return r;
}

static int opal_setup_user(struct crypt_device *cd, int fd, uint32_t segment_number,
			   const void *admin_key, size_t admin_key_len)
{
	int r;
	struct opal_lock_unlock *user_add_to_lr = crypt_safe_alloc(sizeof(*user_add_to_lr));

	if (!user_add_to_lr)
		return -ENOMEM;

	*user_add_to_lr = (struct opal_lock_unlock) {
		.session = {
			.who = segment_number + 1,
			.opal_key = {
				.lr = segment_number,
				.key_len = admin_key_len,
			},
		},
		.l_state = OPAL_RO,
	};

	crypt_safe_memcpy(user_add_to_lr->session.opal_key.key, admin_key, admin_key_len);

	r = opal_ioctl(cd, fd, IOC_OPAL_ACTIVATE_USR, &user_add_to_lr->session);
	if (r < 0)
		goto out;
	if (r != OPAL_STATUS_SUCCESS) {
		log_dbg(cd, "Failed to activate OPAL user on device '%s': %s",
			crypt_get_device_name(cd), opal_status_to_string(r));
		r = -EINVAL;
		goto out;
	}

	r = opal_ioctl(cd, fd, IOC_OPAL_ADD_USR_TO_LR, user_add_to_lr);
	if (r < 0)
		goto out;
	if (r != OPAL_STATUS_SUCCESS) {
		log_dbg(cd, "Failed to add OPAL user to locking range %u (RO) on device '%s': %s",
			segment_number, crypt_get_device_name(cd), opal_status_to_string(r));
		r = -EINVAL;
		goto out;
	}

	user_add_to_lr->l_state = OPAL_RW;

	r = opal_ioctl(cd, fd, IOC_OPAL_ADD_USR_TO_LR, user_add_to_lr);
	if (r < 0)
		goto out;
	if (r != OPAL_STATUS_SUCCESS) {
		log_dbg(cd, "Failed to add OPAL user to locking range %u (RW) on device '%s': %s",
			segment_number, crypt_get_device_name(cd), opal_status_to_string(r));
		r = -EINVAL;
	}
out:
	crypt_safe_free(user_add_to_lr);

	return r;
}

static int opal_set_new_pw(struct crypt_device *cd,
			   int fd,
			   const void *current_pin,
			   size_t current_pin_size,
			   uint8_t segment_in_sum,
			   uint32_t segment_number,
			   uint32_t opal_user_id,
			   const struct volume_key *new_pin)
{
	int r;
	struct opal_new_pw *new_pw;

	assert(crypt_volume_key_length(new_pin) <= OPAL_KEY_LEN_MAX);
	assert(!current_pin_size || current_pin);
	assert(current_pin_size <= OPAL_KEY_LEN_MAX);

	new_pw = crypt_safe_alloc(sizeof(struct opal_new_pw));
	if (!new_pw)
		return -ENOMEM;

	*new_pw = (struct opal_new_pw) {
		.session = {
			.sum = segment_in_sum,
			.who = opal_user_id,
			.opal_key = {
				.lr = segment_number,
				.key_len = current_pin_size,
			},
		},
		.new_user_pw = {
			.who = segment_number + 1,
			.opal_key = {
				.key_len = crypt_volume_key_length(new_pin),
				.lr = segment_number,
			},
		},
	};
	crypt_safe_memcpy(new_pw->new_user_pw.opal_key.key, crypt_volume_key_get_key(new_pin),
			  crypt_volume_key_length(new_pin));

	/* current_pin_size is set to 0 during initial setup of SUM enabled locking range */
	if (current_pin_size)
		crypt_safe_memcpy(new_pw->session.opal_key.key, current_pin, current_pin_size);

	r = opal_ioctl(cd, fd, IOC_OPAL_SET_PW, new_pw);
	if (r < 0)
		goto out;
	if (r != OPAL_STATUS_SUCCESS) {
		log_dbg(cd, "Failed to set OPAL user password on device '%s': (%d) %s",
			crypt_get_device_name(cd), r, opal_status_to_string(r));
		r = -EINVAL;
		goto out;
	}

	r = 0;
out:
	crypt_safe_free(new_pw);

	return r;
}

/* requires opal lock */
int opal_setup_ranges(struct crypt_device *cd,
		      struct device *dev,
		      const struct volume_key *vk,
		      uint64_t range_start_blocks,
		      uint64_t range_length_blocks,
		      uint32_t opal_block_bytes,
		      uint32_t segment_number,
		      const void *admin_key,
		      size_t admin_key_len,
		      bool disable_sum,
		      bool *r_sum_used)
{
	struct opal_lock_unlock *lock = NULL;
	int r, fd;
	uint8_t sum_supported, range_policy = 0, segment_in_sum = 0;

	assert(cd);
	assert(dev);
	assert(vk);
	assert(admin_key);
	assert(opal_block_bytes >= SECTOR_SIZE);
	assert(r_sum_used);

	if (admin_key_len > OPAL_KEY_LEN_MAX || crypt_volume_key_length(vk) > OPAL_KEY_LEN_MAX)
		return -EINVAL;

	if (((UINT64_MAX / opal_block_bytes) < range_start_blocks) ||
	    ((UINT64_MAX / opal_block_bytes) < range_length_blocks))
		return -EINVAL;

	fd = device_open(cd, dev, O_RDONLY);
	if (fd < 0)
		return -EIO;

	/* Not all drivers support Single User Mode, so query and adjust the setup accordingly */
	r = opal_sum_supported(cd, dev);
	if (r < 0)
		return r;
	/* sum supported */
	sum_supported = !!r;

	r = opal_enabled(cd, dev);
	if (r < 0)
		return r;

	/* If device was already activated with SUM we do not plan to disable it */
	if (r && sum_supported && disable_sum)
		log_err(cd, _("Device %s already activated for HW OPAL. Flag --disable-sum ignored."),
			crypt_get_device_name(cd));

	/* If OPAL has never been enabled, we need to take ownership and do basic setup first */
	if (r == 0)
		r = opal_activate_lsp(cd, fd, sum_supported && !disable_sum, admin_key, admin_key_len,
				      &range_policy, &segment_in_sum);
	else
		r = opal_reuse_active_lsp(cd, fd, sum_supported, segment_number, admin_key,
					  admin_key_len, &range_policy, &segment_in_sum);
	if (r < 0)
		goto out;

	/* In SUM, user is already active and properly assigned to LR */
	if (!segment_in_sum) {
		r = opal_setup_user(cd, fd, segment_number, admin_key, admin_key_len);
		if (r < 0)
			goto out;
	}

	/*
	 * In SUM we have to authenticate using the User authority (associated with the locking
	 * range) even though it was just created and it has empty passphrase (per OPAL2 SUM std.).
	 *
	 * Admin authority can not change User authority passphrase. It would defeat the purpose
	 * of the SUM extension.
	 */
	r = opal_set_new_pw(cd, fd,
			    segment_in_sum ? NULL: admin_key,
			    segment_in_sum ? 0 : admin_key_len,
			    segment_in_sum,
			    segment_number,
			    segment_in_sum ? segment_number + 1 : OPAL_ADMIN1,
			    vk);
	if (r < 0)
		goto out;

	r = opal_setup_range(cd, fd, segment_in_sum, range_policy, segment_number,
			     range_start_blocks, range_length_blocks, vk, admin_key, admin_key_len);
	if (r < 0)
		goto out;

	/* After setup an OPAL device is unlocked, but the expectation with cryptsetup is that it needs
	 * to be activated separately, so lock it immediately. */
	lock = crypt_safe_alloc(sizeof(struct opal_lock_unlock));
	if (!lock) {
		r = -ENOMEM;
		goto out;
	}
	*lock = (struct opal_lock_unlock) {
		.l_state = OPAL_LK,
		.session = {
			.who = segment_number + 1,
			.opal_key = {
				.key_len = crypt_volume_key_length(vk),
				.lr = segment_number,
			},
		}
	};
	crypt_safe_memcpy(lock->session.opal_key.key, crypt_volume_key_get_key(vk),
			  crypt_volume_key_length(vk));

	r = opal_ioctl(cd, fd, IOC_OPAL_LOCK_UNLOCK, lock);
	if (r < 0)
		goto out;
	if (r != OPAL_STATUS_SUCCESS) {
		log_dbg(cd, "Failed to lock OPAL device '%s': %s",
			crypt_get_device_name(cd), opal_status_to_string(r));
		r = -EINVAL;
		goto out;
	}

	/* Double check the locking range is locked and the ranges are set up as configured */
	r = opal_range_check_attributes_fd(cd, fd, segment_number, vk,
					   &(uint64_t) {range_start_blocks * opal_block_bytes / SECTOR_SIZE},
					   &(uint64_t) {range_length_blocks * opal_block_bytes / SECTOR_SIZE},
					   &(bool) {true}, &(bool){true}, NULL, NULL);

	/* Only if SUM was configured successfully add explicit SUM LUKS2 requirement flag */
	*r_sum_used = segment_in_sum != 0;
out:
	crypt_safe_free(lock);

	return r;
}

static int opal_lock_unlock(struct crypt_device *cd,
			    struct device *dev,
			    uint32_t segment_number,
			    const struct volume_key *vk,
			    bool lock)
{
	struct opal_lock_unlock *unlock;
	int r, fd;

	if (opal_supported(cd, dev) <= 0)
		return -ENOTSUP;
	if (!lock && (!vk || crypt_volume_key_length(vk) > OPAL_KEY_LEN_MAX))
		return -EINVAL;

	fd = device_open(cd, dev, O_RDONLY);
	if (fd < 0)
		return -EIO;

	unlock = crypt_safe_alloc(sizeof(struct opal_lock_unlock));
	if (!unlock)
		return -ENOMEM;
	*unlock = (struct opal_lock_unlock) {
		.l_state = lock ? OPAL_LK : OPAL_RW,
		.session = {
			.who = segment_number + 1,
			.opal_key = {
				.lr = segment_number,
			},
		},
	};

	if (!lock) {
		unlock->session.opal_key.key_len = crypt_volume_key_length(vk);
		crypt_safe_memcpy(unlock->session.opal_key.key, crypt_volume_key_get_key(vk),
				  crypt_volume_key_length(vk));
	}

	r = opal_ioctl(cd, fd, IOC_OPAL_LOCK_UNLOCK, unlock);
	if (r < 0) {
		r = -ENOTSUP;
		log_dbg(cd, "OPAL not supported on this kernel version, refusing.");
		goto out;
	}
	if (r == OPAL_STATUS_NOT_AUTHORIZED) /* We'll try again with a different key. */ {
		r = -EPERM;
		log_dbg(cd, "Failed to %slock OPAL device '%s': permission denied",
			lock ? "" : "un", crypt_get_device_name(cd));
		goto out;
	}
	if (r != OPAL_STATUS_SUCCESS) {
		log_dbg(cd, "Failed to %slock OPAL device '%s': %s",
			lock ? "" : "un", crypt_get_device_name(cd), opal_status_to_string(r));
		r = -EINVAL;
		goto out;
	}

	/* If we are unlocking, also tell the kernel to automatically unlock when resuming
	 * from suspend, otherwise the drive will be locked and everything will go up in flames.
	 * Also set the flag to allow locking without having to pass the key again.
	 * But do not error out if this fails, as the device will already be unlocked.
	 *
	 * On a lock path we have to overwrite the cached key from kernel otherwise the locking range
	 * gets unlocked automatically after system resume even when cryptsetup previously locked it
	 * on purpose (crypt_deactivate* or crypt_suspend)
	 */
	if (!lock)
		unlock->flags = OPAL_SAVE_FOR_LOCK;

	r = opal_ioctl(cd, fd, IOC_OPAL_SAVE, unlock);
	if (r < 0)
		goto out;
	if (r != OPAL_STATUS_SUCCESS) {
		if (!lock)
			log_std(cd, "Failed to prepare OPAL device '%s' for sleep resume, be aware before suspending: %s",
				crypt_get_device_name(cd), opal_status_to_string(r));
		else
			log_std(cd, "Failed to erase OPAL key for device '%s' from kernel: %s",
				crypt_get_device_name(cd), opal_status_to_string(r));
		r = 0;
	}
out:
	crypt_safe_free(unlock);

	return r;
}

/* requires opal lock */
int opal_lock(struct crypt_device *cd, struct device *dev, uint32_t segment_number)
{
	return opal_lock_unlock(cd, dev, segment_number, NULL, /* lock= */ true);
}

/* requires opal lock */
int opal_unlock(struct crypt_device *cd,
		struct device *dev,
		uint32_t segment_number,
		const struct volume_key *vk)
{
	return opal_lock_unlock(cd, dev, segment_number, vk, /* lock= */ false);
}

/*
 * It does not require opal lock. This completely destroys
 * data on whole OPAL block device. Serialization does not
 * make sense here.
 */
int opal_factory_reset(struct crypt_device *cd,
		       struct device *dev,
		       const char *password,
		       size_t password_len)
{
	struct opal_key *reset;
	int r, fd;

	assert(cd);
	assert(dev);
	assert(password);

	if (password_len > OPAL_KEY_LEN_MAX)
		return -EINVAL;

	/*
	 * Submit PSID reset on R/W file descriptor so it
	 * triggers blkid rescan after we close it.
	 */
	fd = device_open(cd, dev, O_RDWR);
	if (fd < 0)
		return -EIO;

	reset = crypt_safe_alloc(sizeof(struct opal_key));
	if (!reset)
		return -ENOMEM;
	*reset = (struct opal_key) {
		.key_len = password_len,
	};
	crypt_safe_memcpy(reset->key, password, password_len);

	r = opal_ioctl(cd, fd, IOC_OPAL_PSID_REVERT_TPR, reset);
	if (r < 0) {
		r = -ENOTSUP;
		log_dbg(cd, "OPAL not supported on this kernel version, refusing.");
		goto out;
	}
	if (r == OPAL_STATUS_NOT_AUTHORIZED) /* We'll try again with a different key. */ {
		r = -EPERM;
		log_dbg(cd, "Failed to reset OPAL device '%s', incorrect PSID?",
			crypt_get_device_name(cd));
		goto out;
	}
	if (r != OPAL_STATUS_SUCCESS) {
		r = -EINVAL;
		log_dbg(cd, "Failed to reset OPAL device '%s' with PSID: %s",
			crypt_get_device_name(cd), opal_status_to_string(r));
		goto out;
	}
out:
	crypt_safe_free(reset);

	return r;
}

/* requires opal lock */
int opal_reset_segment(struct crypt_device *cd,
		       struct device *dev,
		       uint32_t segment_number,
		       const uint64_t *check_offset_sectors,
		       const uint64_t *check_length_sectors,
		       const char *password,
		       size_t password_len)
{
	int r, fd;
	struct opal_session_info *user_session = NULL;
	struct opal_user_lr_setup *setup = NULL;
	uint32_t sum_supported;
	uint8_t segment_in_sum = 0;

	assert(cd);
	assert(dev);
	assert(password);

	if (password_len > OPAL_KEY_LEN_MAX)
		return -EINVAL;

	if (opal_enabled(cd, dev) <= 0)
		return -EINVAL;

	/* Not all drivers support Single User Mode, so query and adjust the setup accordingly */
	r = opal_sum_supported(cd, dev);
	if (r < 0)
		return r;
	sum_supported = !!r;

	fd = device_open(cd, dev, O_RDONLY);
	if (fd < 0) {
		r = -EIO;
		goto out;
	}

	user_session = crypt_safe_alloc(sizeof(struct opal_session_info));
	if (!user_session)
		return -ENOMEM;
	*user_session = (struct opal_session_info) {
		.who = OPAL_ADMIN1,
		.opal_key = {
			.lr = segment_number,
			.key_len = password_len,
		},
	};
	crypt_safe_memcpy(user_session->opal_key.key, password, password_len);

	/* Locking range number may come from untrusted metadata, check it is set up as expected */
	if (check_offset_sectors && check_length_sectors) {
		r = opal_range_check_attributes_session_fd(cd, fd, user_session,
							   check_offset_sectors, check_length_sectors,
							   NULL, NULL, NULL, NULL);
		if (r < 0)
			goto out;
	}

	if (sum_supported) {
		r = opal_get_sum_status_anybody(cd, fd, segment_number, NULL, &segment_in_sum);
		if (r < 0)
			goto out;
	}

	if (segment_in_sum) {
		r = opal_ioctl(cd, fd, IOC_OPAL_ERASE_LR, user_session);
		if (r == OPAL_STATUS_NOT_AUTHORIZED) {
			log_dbg(cd, "Failed to erase SUM OPAL locking range for device '%s', incorrect password?",
				crypt_get_device_name(cd));
			r = -EPERM;
		} else if (r != OPAL_STATUS_SUCCESS) {
			log_dbg(cd, "Failed to erase SUM OPAL locking range %u on device '%s': %s",
				segment_number, crypt_get_device_name(cd), opal_status_to_string(r));
			r = -EINVAL;
		}

		/* Locking range in SUM is properly disabled after 'Erase' method. Exit early. */
		goto out;
	}

	r = opal_ioctl(cd, fd, IOC_OPAL_SECURE_ERASE_LR, user_session);
	if (r < 0)
		goto out;
	else if (r == OPAL_STATUS_NOT_AUTHORIZED) {
		log_dbg(cd, "Failed to reset (secure erase) OPAL locking range for device '%s', incorrect password?",
			crypt_get_device_name(cd));
		r = -EPERM;
		goto out;
	} else if (r != OPAL_STATUS_SUCCESS) {
		log_dbg(cd, "Failed to reset (secure erase) OPAL locking range %u on device '%s': %s",
			segment_number, crypt_get_device_name(cd), opal_status_to_string(r));
		r = -EINVAL;
		goto out;
	}

	/* Disable the locking range */
	setup = crypt_safe_alloc(sizeof(struct opal_user_lr_setup));
	if (!setup) {
		r = -ENOMEM;
		goto out;
	}
	*setup = (struct opal_user_lr_setup) {
		.session = {
			.who = OPAL_ADMIN1,
			.opal_key = {
				.lr = segment_number,
				.key_len = password_len,
			},
		},
	};
	crypt_safe_memcpy(setup->session.opal_key.key, password, password_len);

	r = opal_ioctl(cd, fd, IOC_OPAL_LR_SETUP, setup);
	if (r < 0)
		goto out;
	if (r != OPAL_STATUS_SUCCESS) {
		log_dbg(cd, "Failed to disable locking range on OPAL device '%s': %s",
			crypt_get_device_name(cd), opal_status_to_string(r));
		r = -EINVAL;
		goto out;
	}
out:
	crypt_safe_free(user_session);
	crypt_safe_free(setup);

	return r;
}

/*
 * Does not require opal lock (immutable).
 */
int opal_supported(struct crypt_device *cd, struct device *dev)
{
	return opal_query_status(cd, dev, OPAL_FL_SUPPORTED|OPAL_FL_LOCKING_SUPPORTED);
}

/*
 * Does not require opal lock (immutable).
 */
int opal_geometry(struct crypt_device *cd,
		  struct device *dev,
		  bool *ret_align,
		  uint32_t *ret_block_size,
		  uint64_t *ret_alignment_granularity_blocks,
		  uint64_t *ret_lowest_lba_blocks)
{
	int fd;

	assert(cd);
	assert(dev);

	fd = device_open(cd, dev, O_RDONLY);
	if (fd < 0)
		return -EIO;

	return opal_geometry_fd(cd, fd, ret_align, ret_block_size,
				ret_alignment_granularity_blocks, ret_lowest_lba_blocks);
}

/* requires opal lock */
int opal_range_check_locked(struct crypt_device *cd,
		     struct device *dev,
		     uint32_t segment_number,
		     const struct volume_key *user_pin,
		     bool *ret_read_locked,
		     bool *ret_write_locked)
{
	int fd;

	assert(cd);
	assert(dev);

	if (crypt_volume_key_length(user_pin) > OPAL_KEY_LEN_MAX)
		return -EINVAL;

	if (device_locked(device_get_lock_handle(dev)))
		fd = device_open_locked(cd, dev, O_RDONLY);
	else
		fd = device_open(cd, dev, O_RDONLY);
	if (fd < 0)
		return -EIO;

	return opal_range_check_attributes_fd(cd, fd, segment_number, user_pin,
					      NULL, NULL, NULL,
					      NULL, ret_read_locked, ret_write_locked);
}

/* requires opal lock */
int opal_range_check_attributes_and_get_lock_state(struct crypt_device *cd,
		     struct device *dev,
		     uint32_t segment_number,
		     const struct volume_key *vk,
		     const uint64_t *check_offset_sectors,
		     const uint64_t *check_length_sectors,
		     bool *ret_read_locked,
		     bool *ret_write_locked)
{
	int fd;

	assert(cd);
	assert(dev);
	assert(vk);

	if (crypt_volume_key_length(vk) > OPAL_KEY_LEN_MAX)
		return -EINVAL;

	fd = device_open(cd, dev, O_RDONLY);
	if (fd < 0)
		return -EIO;

	return opal_range_check_attributes_fd(cd, fd, segment_number, vk,
					      check_offset_sectors, check_length_sectors, NULL,
					      NULL, ret_read_locked, ret_write_locked);
}

static int opal_lock_internal(struct crypt_device *cd, struct device *opal_device, struct crypt_lock_handle **opal_lock)
{
	char *lock_resource;
	int devfd, r;
	struct stat st;

	if (!crypt_metadata_locking_enabled()) {
		*opal_lock = NULL;
		return 0;
	}

	/*
	 * This also asserts we do not hold any metadata lock on the same device to
	 * avoid deadlock (OPAL lock must be taken first)
	 */
	devfd = device_open(cd, opal_device, O_RDONLY);
	if (devfd < 0)
		return -EINVAL;

	if (fstat(devfd, &st) || !S_ISBLK(st.st_mode))
		return -EINVAL;

	r = asprintf(&lock_resource, "OPAL_%d:%d", major(st.st_rdev), minor(st.st_rdev));
	if (r < 0)
		return -ENOMEM;

	r = crypt_write_lock(cd, lock_resource, true, opal_lock);

	free(lock_resource);

	return r;
}

int opal_exclusive_lock(struct crypt_device *cd, struct device *opal_device, struct crypt_lock_handle **opal_lock)
{
	if (!cd || !opal_device || (crypt_get_type(cd) && strcmp(crypt_get_type(cd), CRYPT_LUKS2)))
		return -EINVAL;

	return opal_lock_internal(cd, opal_device, opal_lock);
}

void opal_exclusive_unlock(struct crypt_device *cd, struct crypt_lock_handle *opal_lock)
{
	crypt_unlock_internal(cd, opal_lock);
}

struct level_0_discovery_header {
	uint32_t length;
	uint32_t revision;
	uint8_t reserved[8];
	uint8_t vendor_specific[32];
}  __attribute__ ((packed));

struct level_0_discovery_feature_shared {
	uint16_t feature_code;
	uint8_t reserved_minor : 4;
	uint8_t descriptor_version : 4;
	uint8_t length;
}  __attribute__ ((packed));

static crypt_status_hw_encryption_info opal_discovery0(struct crypt_device *cd)
{
	int fd;
	int r, feat_length;
	struct opal_discovery discovery;
	struct level_0_discovery_header *dh;
	struct level_0_discovery_feature_shared *feat_hdr;
	char buf[4096];
	const char *feature;
	void *feat_ptr, *feat_end;
	crypt_status_hw_encryption_info hw_enc, hw_enc_final;

	fd = device_open(cd, crypt_data_device(cd), O_RDONLY);
	if (fd < 0)
		return CRYPT_HW_INVALID;

	discovery.data = (uintptr_t)buf;
	discovery.size = sizeof(buf);
	memset(buf, 0, sizeof(buf));

	r = opal_ioctl(cd, fd, IOC_OPAL_DISCOVERY, &discovery);
	if (r < 0)
		return CRYPT_HW_INVALID;

	dh = (struct level_0_discovery_header *)buf;
	feat_ptr = buf + sizeof(*dh);
	feat_end = buf + be32_to_cpu(dh->length);

	hw_enc = hw_enc_final = CRYPT_HW_INVALID;
	while (feat_ptr < feat_end) {
		feat_hdr = feat_ptr;
		/* Length defines data following the header [3.3.6 Core spec] */
		feat_length = feat_hdr->length + sizeof(*feat_hdr);

		switch (be16_to_cpu(feat_hdr->feature_code)) {
		/*   0x0000: reserved */
		case 0x0001: feature = "TPer"; break;
		case 0x0002: feature = "Locking"; break;
		case 0x0003: feature = "Geometry"; break;
		case 0x0004: feature = "Secure messaging"; break;
		case 0x0005: feature = "SIIS"; break;
		/*   0x00ff: reserved */
		/*   0x0100 - 0x03ff: SSCs */
		case 0x0100: feature = "Enterprise"; hw_enc = CRYPT_HW_OTHER; break;
		case 0x0200: feature = "Opal1"; hw_enc = CRYPT_HW_OTHER; break;
		case 0x0201: feature = "SUM"; hw_enc = CRYPT_HW_OPAL_SUM; break;
		case 0x0202: feature = "Data store"; break;
		case 0x0203: feature = "Opal2"; hw_enc = CRYPT_HW_OPAL; break;
		case 0x0301: feature = "Opalite"; hw_enc = CRYPT_HW_OTHER;  break;
		case 0x0302: feature = "Pyrite1"; hw_enc = CRYPT_HW_OTHER;  break;
		case 0x0303: feature = "Pyrite2"; hw_enc = CRYPT_HW_OTHER;  break;
		case 0x0304: feature = "Ruby"; hw_enc = CRYPT_HW_OTHER; break;
		case 0x0305: feature = "KPIO"; break;
		/*   0x0400 - 0xbfff reserved */
		case 0x0401: feature = "Locking LBA ranges"; break;
		case 0x0402: feature = "Block SID"; break;
		case 0x0403: feature = "NS locking"; break;
		case 0x0404: feature = "Data removal"; break;
		case 0x0405: feature = "NS geometry"; break;
		case 0x0407: feature = "NS Shadow MBR"; break;
		case 0x0409: feature = "CPIN"; break;
		case 0x040a: feature = "NS KPIO"; break;
		/*   0xC000 - 0xffff vendor specific */
		default: feature = "(unknown)"; break;
		}

		log_dbg(cd, "Feature 0x%03x %s", be16_to_cpu(feat_hdr->feature_code), feature);

		feat_ptr = (char *)feat_ptr + feat_length;
		if (hw_enc > hw_enc_final)
			hw_enc_final = hw_enc;
	}

	return hw_enc_final;
}

crypt_status_hw_encryption_info crypt_status_hw_encryption(struct crypt_device *cd)
{
	int r;

	r = opal_discovery0(cd);
	if (r > CRYPT_HW_INVALID)
		return r;

	/* Fallback if Discovery is not available */
	if (opal_supported(cd, crypt_data_device(cd)) <= 0)
		return CRYPT_HW_INVALID;

	r = opal_sum_supported(cd, crypt_data_device(cd));
	return r > 0 ? CRYPT_HW_OPAL_SUM : CRYPT_HW_OPAL;
}

int crypt_get_hw_opal_enabled(struct crypt_device *cd)
{
	int fd, r;

	if (!cd)
		return -EINVAL;

	fd = device_open(cd, crypt_data_device(cd), O_RDONLY);
	if (fd < 0)
		return -EIO;

	/* If OPAL2 locking is not supported, return immediately */
	r = opal_query_status_fd(cd, fd, OPAL_FL_SUPPORTED | OPAL_FL_LOCKING_SUPPORTED);
	if (r <= 0)
		return r;

	return opal_query_status_fd(cd, fd, OPAL_FL_LOCKING_ENABLED);
}

int crypt_hw_opal_locking_ranges_max(struct crypt_device *cd __attribute__((unused)))
{
	return OPAL_MAX_LRS;
}

static crypt_hw_opal_lock_state opal_lock_state_translate(unsigned int sed_opal_lock_state)
{
	switch(sed_opal_lock_state) {
	case OPAL_RW:
		return CRYPT_HW_OPAL_RW;
	case OPAL_RO:
		return CRYPT_HW_OPAL_RO;
	case OPAL_LK:
	default: /* fall-through */
		return CRYPT_HW_OPAL_LOCKED;
	}
}

/* returns 1 on success, 0 if LR is not active, negative errno on fatal error */
static int opal_get_range(struct crypt_device *cd,
		  int fd,
		  uint32_t opal_block_size,
		  bool sum_undefined,
		  struct opal_lr_status *lrs,
		  const struct opal_sum_ranges *sum_ranges,
		  struct crypt_hw_opal_range *ret_opal_range)
{
	int r;
	crypt_hw_opal_feature_state sum, range_policy;

	assert(lrs);
	assert(sum_ranges);
	assert(ret_opal_range);

	r = opal_ioctl(cd, fd, IOC_OPAL_GET_LR_STATUS, lrs);
	if (r < 0)
		return r;
	if (r == OPAL_STATUS_NOT_AUTHORIZED)
		return -EPERM;
	if (r != OPAL_STATUS_SUCCESS)
		return 0;

	/* FIXME: fine tune condition when do not report LR back to the caller */
	if (!lrs->range_start && !lrs->range_length && !lrs->RLE && !lrs->WLE)
		return 0;

	if (sum_undefined)
		sum = CRYPT_HW_OPAL_FEATURE_UNDEFINED;
	else
		sum = opal_segment_in_sum(lrs->session.opal_key.lr, sum_ranges);

	/*
	 * Do not confuse callers by range policy set to enabled when LR is not in
	 * properly configured for SUM.
	 */
	if (sum != CRYPT_HW_OPAL_FEATURE_ENABLED)
		range_policy = sum;
	else if (sum_ranges->range_policy)
		range_policy = CRYPT_HW_OPAL_FEATURE_ENABLED;
	else
		range_policy = CRYPT_HW_OPAL_FEATURE_DISABLED;

	*ret_opal_range = (struct crypt_hw_opal_range) {
			.id = lrs->session.opal_key.lr,
			.offset = lrs->range_start * opal_block_size,
			.length = lrs->range_length * opal_block_size,
			.read_locking_enabled = lrs->RLE,
			.write_locking_enabled = lrs->WLE,
			.lock_state = opal_lock_state_translate(lrs->l_state),
			.sum = sum,
			.range_policy = range_policy,
	};

	return 1;
}

int opal_get_single_range_params(struct crypt_device *cd,
			 struct device *dev,
			 uint32_t opal_user_id,
			 uint8_t opal_locking_range_id,
			 const void *opal_key,
			 size_t opal_key_size,
			 struct crypt_hw_opal_range *ret_opal_range)
{
	int fd, r;
	uint32_t opal_block_size;
	struct opal_lr_status *lrs;
	struct opal_sum_ranges sum_ranges = {};
	bool sum_undefined = false;

	assert(ret_opal_range);

	if (opal_key_size > OPAL_KEY_LEN_MAX)
		return -EINVAL;

	fd = device_open(cd, dev, O_RDONLY);
	if (fd < 0)
		return -EIO;

	r = opal_geometry_fd(cd, fd, NULL, &opal_block_size, NULL, NULL);
	if (r != OPAL_STATUS_SUCCESS)
		return -EINVAL;

	/* check if kernel recognizes the device as SUM capable */
	r = opal_query_status_fd(cd, fd, OPAL_FL_SUM_SUPPORTED);
	if (r < 0)
		return r;

	/* Check locking ranges SUM state only if the device advertises SUM support */
	if (r) {
		r = opal_get_sum_ranges_anybody(cd, fd, &sum_ranges);
		sum_undefined = (r < 0);
	}

	lrs = crypt_safe_alloc(sizeof(*lrs));
	if (!lrs)
		return -ENOMEM;

	*lrs = (struct opal_lr_status) {
		.session = {
			.who = opal_user_id,
			.opal_key = {
				.lr = opal_locking_range_id,
				.key_len = opal_key_size,
			}
		}
	};
	crypt_safe_memcpy(lrs->session.opal_key.key, opal_key, opal_key_size);

	r = opal_get_range(cd, fd, opal_block_size, sum_undefined, lrs, &sum_ranges, ret_opal_range);

	crypt_safe_free(lrs);

	return r;
}

int opal_get_ranges_params(struct crypt_device *cd,
			 struct device *dev,
			 uint32_t opal_user_id,
			 const void *opal_key,
			 size_t opal_key_size,
			 struct crypt_hw_opal_range *opal_ranges,
			 size_t opal_ranges_count)
{
	int fd, r;
	uint32_t opal_block_size;
	uint8_t lr = 0;
	struct opal_lr_status *lrs;
	struct opal_sum_ranges sum_ranges = {};
	struct crypt_hw_opal_range tmp = {};
	size_t stored_ranges = 0;
	bool sum_undefined = false;

	assert(opal_ranges);
	assert(opal_ranges_count > 0);

	if (opal_key_size > OPAL_KEY_LEN_MAX)
		return -EINVAL;

	fd = device_open(cd, dev, O_RDONLY);
	if (fd < 0)
		return -EIO;

	r = opal_geometry_fd(cd, fd, NULL, &opal_block_size, NULL, NULL);
	if (r != OPAL_STATUS_SUCCESS)
		return -EINVAL;

	/* check if kernel recognizes the device as SUM capable */
	r = opal_query_status_fd(cd, fd, OPAL_FL_SUM_SUPPORTED);
	if (r < 0)
		return r;

	/* Check locking ranges SUM state only if the device advertises SUM support */
	if (r) {
		r = opal_get_sum_ranges_anybody(cd, fd, &sum_ranges);
		sum_undefined = (r < 0);
	}

	lrs = crypt_safe_alloc(sizeof(*lrs));
	if (!lrs)
		return -ENOMEM;

	*lrs = (struct opal_lr_status) {
		.session = {
			.who = opal_user_id,
			.opal_key = {
				.key_len = opal_key_size,
			}
		}
	};
	crypt_safe_memcpy(lrs->session.opal_key.key, opal_key, opal_key_size);

	for (lr = 0; lr < OPAL_MAX_LRS; lr++) {
		lrs->session.opal_key.lr = lr;

		r = opal_get_range(cd, fd, opal_block_size, sum_undefined, lrs, &sum_ranges, &tmp);
		if (r == 1) {
			if (stored_ranges < opal_ranges_count)
				opal_ranges[stored_ranges++] = tmp;
			else
				r = -ENOSPC;
		}
		if (r < 0)
			goto out;
	}

	r = stored_ranges;
out:
	crypt_safe_free(lrs);
	if (r < 0)
		memset(opal_ranges, 0, opal_ranges_count * sizeof(*opal_ranges));

	return r;
}

int opal_change_pin(struct crypt_device *cd,
		    struct device *dev,
		    uint32_t segment_number,
		    const struct volume_key *user_pin,
		    const struct volume_key *new_user_pin)
{
	int fd;

	assert(user_pin);
	assert(new_user_pin);

	if (crypt_volume_key_length(new_user_pin) > OPAL_KEY_LEN_MAX ||
	    crypt_volume_key_length(user_pin) > OPAL_KEY_LEN_MAX)
		return -EINVAL;

	if (device_locked(device_get_lock_handle(dev)))
		fd = device_open_locked(cd, dev, O_RDONLY);
	else
		fd = device_open(cd, dev, O_RDONLY);
	if (fd < 0)
		return -EIO;

	return opal_set_new_pw(cd, fd, crypt_volume_key_get_key(user_pin),
			       crypt_volume_key_length(user_pin),
			       crypt_get_hw_opal_sum_enabled(cd) == 1 ? 1 : 0,
			       segment_number,
			       segment_number + 1, /* User is already configured */
			       new_user_pin);
}
#else
#pragma GCC diagnostic ignored "-Wunused-parameter"

int opal_setup_ranges(struct crypt_device *cd,
		      struct device *dev,
		      const struct volume_key *vk,
		      uint64_t range_start_blocks,
		      uint64_t range_length_blocks,
		      uint32_t opal_block_bytes,
		      uint32_t segment_number,
		      const void *admin_key,
		      size_t admin_key_len,
		      bool disable_sum,
		      bool *r_sum_used)
{
	return -ENOTSUP;
}

int opal_lock(struct crypt_device *cd, struct device *dev, uint32_t segment_number)
{
	return -ENOTSUP;
}

int opal_unlock(struct crypt_device *cd,
		struct device *dev,
		uint32_t segment_number,
		const struct volume_key *vk)
{
	return -ENOTSUP;
}

int opal_supported(struct crypt_device *cd, struct device *dev)
{
	return -ENOTSUP;
}

int opal_factory_reset(struct crypt_device *cd,
		       struct device *dev,
		       const char *password,
		       size_t password_len)
{
	return -ENOTSUP;
}

int opal_reset_segment(struct crypt_device *cd,
		       struct device *dev,
		       uint32_t segment_number,
		       const uint64_t *check_offset_sectors,
		       const uint64_t *check_length_sectors,
		       const char *password,
		       size_t password_len)
{
	return -ENOTSUP;
}

int opal_geometry(struct crypt_device *cd,
		  struct device *dev,
		  bool *ret_align,
		  uint32_t *ret_block_size,
		  uint64_t *ret_alignment_granularity_blocks,
		  uint64_t *ret_lowest_lba_blocks)
{
	return -ENOTSUP;
}

int opal_range_check_locked(struct crypt_device *cd,
		     struct device *dev,
		     uint32_t segment_number,
		     const struct volume_key *user_pin,
		     bool *ret_read_locked,
		     bool *ret_write_locked)
{
	return -ENOTSUP;
}

int opal_range_check_attributes_and_get_lock_state(struct crypt_device *cd,
		     struct device *dev,
		     uint32_t segment_number,
		     const struct volume_key *vk,
		     const uint64_t *check_offset_sectors,
		     const uint64_t *check_length_sectors,
		     bool *ret_read_locked,
		     bool *ret_write_locked)
{
	return -ENOTSUP;
}

int opal_exclusive_lock(struct crypt_device *cd, struct device *opal_device, struct crypt_lock_handle **opal_lock)
{
	return -ENOTSUP;
}

void opal_exclusive_unlock(struct crypt_device *cd, struct crypt_lock_handle *opal_lock)
{
}

crypt_status_hw_encryption_info crypt_status_hw_encryption(struct crypt_device *cd)
{
	return CRYPT_HW_INVALID;
}

int crypt_get_hw_opal_enabled(struct crypt_device *cd)
{
	return -ENOTSUP;
}

int crypt_hw_opal_locking_ranges_max(struct crypt_device *cd)
{
	return -ENOTSUP;
}

int opal_get_single_range_params(struct crypt_device *cd,
			 struct device *dev,
			 uint32_t opal_user_id,
			 uint8_t opal_locking_range_id,
			 const void *opal_key,
			 size_t opal_key_size,
			 struct crypt_hw_opal_range *ret_opal_range)
{
	return -ENOTSUP;
}

int opal_get_ranges_params(struct crypt_device *cd,
			 struct device *dev,
			 uint32_t opal_user_id,
			 const void *opal_key,
			 size_t opal_key_size,
			 struct crypt_hw_opal_range *opal_ranges,
			 size_t opal_ranges_count)
{
	return -ENOTSUP;
}

int opal_change_pin(struct crypt_device *cd,
		    struct device *dev,
		    uint32_t segment_number,
		    const struct volume_key *user_pin,
		    const struct volume_key *new_user_pin)
{
	return -ENOTSUP;
}
#endif

/*
 * TCG Storage Architecture Core Specification limits the C_PIN password
 * (used for PSID, Admin and user authorities) to 32 bytes.
 */
int opal_check_pin_size(struct crypt_device *cd, size_t pin_size)
{
	if (pin_size <= OPAL_PIN_MAX_LEN)
		return 0;

	log_err(cd, _("OPAL password or key is too long, maximum length is %d bytes."),
		OPAL_PIN_MAX_LEN);
	return -EINVAL;
}

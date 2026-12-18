// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * utils_safe_memory - safe memory helpers
 *
 * Copyright (C) 2009-2026 Red Hat, Inc. All rights reserved.
 * Copyright (C) 2009-2026 Milan Broz
 */

#include <string.h>
#include <errno.h>
#include <pthread.h>
#include <sys/mman.h>
#include "internal.h"

struct safe_allocation {
	size_t size;
	bool locked;
	char data[0] __attribute__((aligned(8)));
};
#define OVERHEAD offsetof(struct safe_allocation, data)

/*
 * Memory locks apply to whole pages and do not nest, but small allocations
 * share pages. Count locked allocations per page and unlock the page
 * only if the last one is released.
 *
 * The use counts are stored in a hash table with open addressing (linear
 * probing) that is keyed by the exact page address, so two pages never
 * share one use count. The table grows on demand and is released
 * with the last locked allocation.
 */
struct safe_page {
	uintptr_t page;
	size_t count; /* zero means unused entry */
};

#define SAFE_PAGES_MIN 64 /* must be a power of two */
static struct safe_page *safe_pages = NULL;
static size_t safe_pages_size = 0;
static size_t safe_pages_used = 0;
static pthread_mutex_t safe_pages_mutex = PTHREAD_MUTEX_INITIALIZER;

static size_t safe_page_hash(uintptr_t page, size_t pagesize, size_t table_size)
{
	uintptr_t n = page / pagesize;

	/* Mix in upper bits, malloc arenas are aligned to large boundaries. */
	n ^= (n >> 10) ^ (n >> 20);

	return (size_t)n & (table_size - 1);
}

/*
 * Return entry for the page or an unused entry where the page belongs.
 * The table is never full, so the search always ends.
 */
static struct safe_page *safe_page_find(struct safe_page *table, size_t table_size,
					uintptr_t page, size_t pagesize)
{
	size_t i = safe_page_hash(page, pagesize, table_size);

	while (table[i].count && table[i].page != page)
		i = (i + 1) & (table_size - 1);

	return &table[i];
}

/* Ensure that the table has space for new entries and remains at most half full. */
static int safe_pages_reserve(size_t entries, size_t pagesize)
{
	struct safe_page *table, *sp;
	size_t i, table_size = SAFE_PAGES_MIN;

	if (safe_pages && safe_pages_used + entries <= safe_pages_size / 2)
		return 0;

	if (safe_pages)
		table_size = safe_pages_size;

	while (safe_pages_used + entries > table_size / 2) {
		if (table_size > SIZE_MAX / 2 / sizeof(*table))
			return -ENOMEM;
		table_size *= 2;
	}

	table = calloc(table_size, sizeof(*table));
	if (!table)
		return -ENOMEM;

	for (i = 0; safe_pages && i < safe_pages_size; i++) {
		if (!safe_pages[i].count)
			continue;
		sp = safe_page_find(table, table_size, safe_pages[i].page, pagesize);
		*sp = safe_pages[i];
	}

	free(safe_pages);
	safe_pages = table;
	safe_pages_size = table_size;

	return 0;
}

/* Release the table if no page is locked. */
static void safe_pages_release(void)
{
	if (safe_pages_used)
		return;

	free(safe_pages);
	safe_pages = NULL;
	safe_pages_size = 0;
}

static void safe_page_get(uintptr_t page, size_t pagesize)
{
	struct safe_page *sp = safe_page_find(safe_pages, safe_pages_size, page, pagesize);

	if (!sp->count) {
		sp->page = page;
		safe_pages_used++;
	}
	sp->count++;
}

static void safe_page_put(uintptr_t page, size_t pagesize)
{
	struct safe_page *sp = safe_page_find(safe_pages, safe_pages_size, page, pagesize);
	size_t i, j, k, mask = safe_pages_size - 1;

	if (!sp->count || --sp->count)
		return;

	munlock((void *)page, pagesize);
	safe_pages_used--;

	/* Move following entries back, so the search does not stop too early. */
	i = j = sp - safe_pages;
	while (1) {
		j = (j + 1) & mask;
		if (!safe_pages[j].count)
			break;
		k = safe_page_hash(safe_pages[j].page, pagesize, safe_pages_size);
		/* Entry j is reachable from its hash k even with unused entry i. */
		if (i <= j ? (i < k && k <= j) : (i < k || k <= j))
			continue;
		safe_pages[i] = safe_pages[j];
		i = j;
	}
	safe_pages[i].count = 0;
}

/* Only the first and the last page can be shared with other allocations. */
static void safe_pages_range(const struct safe_allocation *alloc, size_t pagesize,
			     uintptr_t *first, uintptr_t *last)
{
	uintptr_t start = (uintptr_t)alloc;

	*first = start - start % pagesize;
	start += alloc->size + OVERHEAD - 1;
	*last = start - start % pagesize;
}

static void safe_lock(struct safe_allocation *alloc)
{
	size_t pagesize = crypt_getpagesize();
	uintptr_t first, last;

	safe_pages_range(alloc, pagesize, &first, &last);

	pthread_mutex_lock(&safe_pages_mutex);

	/*
	 * Without space for use counts the pages could not be unlocked later.
	 * Ignore failure, also if locking is over limit.
	 */
	if (!safe_pages_reserve(2, pagesize) &&
	    !mlock(alloc, alloc->size + OVERHEAD)) {
		safe_page_get(first, pagesize);
		if (last != first)
			safe_page_get(last, pagesize);
		alloc->locked = true;
	}

	safe_pages_release();

	pthread_mutex_unlock(&safe_pages_mutex);
}

static void safe_unlock(struct safe_allocation *alloc)
{
	size_t pagesize = crypt_getpagesize();
	uintptr_t first, last;

	safe_pages_range(alloc, pagesize, &first, &last);

	if (last - first > pagesize)
		munlock((void *)(first + pagesize), last - first - pagesize);

	pthread_mutex_lock(&safe_pages_mutex);

	safe_page_put(first, pagesize);
	if (last != first)
		safe_page_put(last, pagesize);

	safe_pages_release();

	pthread_mutex_unlock(&safe_pages_mutex);

	alloc->locked = false;
}

/*
 * Replacement for memset(s, 0, n) on stack that can be optimized out
 * Also used in safe allocations for explicit memory wipe.
 */
void crypt_safe_memzero(void *data, size_t size)
{
	if (!data)
		return;

	return crypt_backend_memzero(data, size);
}

/* Memcpy helper to avoid spilling sensitive data through additional registers */
void *crypt_safe_memcpy(void *dst, const void *src, size_t size)
{
	if (!dst || !src)
		return NULL;

	return crypt_backend_memcpy(dst, src, size);
}

/* safe allocations */
void *crypt_safe_alloc(size_t size)
{
	struct safe_allocation *alloc;

	if (!size || size > (SIZE_MAX - OVERHEAD))
		return NULL;

	alloc = malloc(size + OVERHEAD);
	if (!alloc)
		return NULL;

	crypt_backend_memzero(alloc, size + OVERHEAD);
	alloc->size = size;

	safe_lock(alloc);

	/* coverity[leaked_storage] */
	return &alloc->data;
}

void crypt_safe_free(void *data)
{
	struct safe_allocation *alloc;
	volatile size_t *s;
	void *p;

	if (!data)
		return;

	p = (char *)data - OVERHEAD;
	alloc = (struct safe_allocation *)p;

	crypt_backend_memzero(data, alloc->size);

	if (alloc->locked)
		safe_unlock(alloc);

	s = (volatile size_t *)&alloc->size;
	*s = 0x55aa55aa;
	free(alloc);
}

void *crypt_safe_realloc(void *data, size_t size)
{
	struct safe_allocation *alloc;
	void *new_data;
	void *p;

	new_data = crypt_safe_alloc(size);

	if (new_data && data) {

		p = (char *)data - OVERHEAD;
		alloc = (struct safe_allocation *)p;

		if (size > alloc->size)
			size = alloc->size;

		crypt_backend_memcpy(new_data, data, size);
	}

	crypt_safe_free(data);
	return new_data;
}

size_t crypt_safe_alloc_size(const void *data)
{
	const void *p;

	if (!data)
		return 0;

	p = (const char *)data - OVERHEAD;

	return ((const struct safe_allocation *)p)->size;
}

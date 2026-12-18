// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * cryptsetup safe memory allocation test
 *
 * Copyright (C) 2026 Milan Broz
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/mman.h>

#include "libcryptsetup.h"

#ifndef ARRAY_SIZE
# define ARRAY_SIZE(arr) (sizeof(arr) / sizeof((arr)[0]))
#endif

#define SMALL_ALLOCS 32
#define SMALL_SIZE 64

#define PAGES_ALLOCS 3000

#define THREADS 4
#define THREAD_SLOTS 64
#define THREAD_LOOPS 20000

static size_t pagesize;

static int is_zero(const char *data, size_t size)
{
	size_t i;

	for (i = 0; i < size; i++)
		if (data[i])
			return 0;
	return 1;
}

/*
 * Basic functionality of exported safe memory functions
 */
static int test_alloc(void)
{
	char *p, *p2;

	if (crypt_safe_alloc(0) || crypt_safe_alloc(SIZE_MAX))
		return EXIT_FAILURE;

	crypt_safe_free(NULL);
	crypt_safe_memzero(NULL, 0);

	p = crypt_safe_alloc(100);
	if (!p || !is_zero(p, 100))
		return EXIT_FAILURE;

	memset(p, 0xaa, 100);
	crypt_safe_memzero(p, 50);
	if (!is_zero(p, 50) || (unsigned char)p[50] != 0xaa)
		return EXIT_FAILURE;

	/* enlarge, data are preserved, the rest is zeroed */
	memset(p, 0xaa, 100);
	p = crypt_safe_realloc(p, 3 * pagesize);
	if (!p || !is_zero(p + 100, 3 * pagesize - 100))
		return EXIT_FAILURE;

	p2 = crypt_safe_alloc(100);
	if (!p2)
		return EXIT_FAILURE;
	memset(p2, 0xaa, 100);
	if (memcmp(p, p2, 100))
		return EXIT_FAILURE;

	/* shrink */
	p = crypt_safe_realloc(p, 10);
	if (!p || memcmp(p, p2, 10))
		return EXIT_FAILURE;
	crypt_safe_free(p2);

	/* zero size frees the allocation */
	if (crypt_safe_realloc(p, 0))
		return EXIT_FAILURE;

	/* no previous allocation */
	p = crypt_safe_realloc(NULL, 10);
	if (!p || !is_zero(p, 10))
		return EXIT_FAILURE;
	crypt_safe_free(p);

	if (crypt_safe_memcpy(NULL, "a", 1) || crypt_safe_memcpy(&p, NULL, 1))
		return EXIT_FAILURE;

	return EXIT_SUCCESS;
}

/*
 * The test replaces mlock() and munlock() called from libcryptsetup
 * and tracks locked pages here. As in the kernel, the lock applies
 * to whole pages and does not nest.
 */
#define LOCKED_PAGES_MAX 4096
static uintptr_t locked_pages[LOCKED_PAGES_MAX];
static unsigned int locked_pages_count;
static pthread_mutex_t locked_pages_mutex = PTHREAD_MUTEX_INITIALIZER;

static void page_set_locked(uintptr_t page, int lock)
{
	unsigned int i;

	for (i = 0; i < locked_pages_count; i++)
		if (locked_pages[i] == page)
			break;

	if (lock && i == locked_pages_count && i < LOCKED_PAGES_MAX)
		locked_pages[locked_pages_count++] = page;
	else if (!lock && i < locked_pages_count)
		locked_pages[i] = locked_pages[--locked_pages_count];
}

static int range_set_locked(uintptr_t addr, size_t len, int lock)
{
	uintptr_t page, last;

	if (!len)
		return 0;

	page = addr / pagesize;
	last = (addr + len - 1) / pagesize;

	pthread_mutex_lock(&locked_pages_mutex);
	for (; page <= last; page++)
		page_set_locked(page, lock);
	pthread_mutex_unlock(&locked_pages_mutex);

	return 0;
}

int mlock(const void *addr, size_t len)
{
	return range_set_locked((uintptr_t)addr, len, 1);
}

int munlock(const void *addr, size_t len)
{
	return range_set_locked((uintptr_t)addr, len, 0);
}

static int is_locked(const void *p)
{
	uintptr_t page = (uintptr_t)p / pagesize;
	unsigned int i;
	int r = 0;

	pthread_mutex_lock(&locked_pages_mutex);
	for (i = 0; i < locked_pages_count; i++)
		if (locked_pages[i] == page) {
			r = 1;
			break;
		}
	pthread_mutex_unlock(&locked_pages_mutex);

	return r;
}

static unsigned int locked_count(void)
{
	unsigned int count;

	pthread_mutex_lock(&locked_pages_mutex);
	count = locked_pages_count;
	pthread_mutex_unlock(&locked_pages_mutex);

	return count;
}

static int same_page(const void *p1, const void *p2)
{
	return (uintptr_t)p1 / pagesize == (uintptr_t)p2 / pagesize;
}

/*
 * Small allocations share a page. A release of one allocation
 * must not unlock the others in the same page.
 */
static int test_lock_shared_page(void)
{
	char *p[SMALL_ALLOCS] = { NULL };
	unsigned int i, j, pages, shared = 0;
	int r = EXIT_FAILURE;

	for (i = 0; i < ARRAY_SIZE(p); i++) {
		p[i] = crypt_safe_alloc(SMALL_SIZE);
		if (!p[i] || !is_locked(p[i]))
			goto out;
	}

	/* Free every allocation that shares a page with some previous one. */
	for (i = 1; i < ARRAY_SIZE(p); i++)
		for (j = 0; j < i; j++)
			if (p[j] && same_page(p[i], p[j])) {
				crypt_safe_free(p[i]);
				p[i] = NULL;
				shared++;
				break;
			}

	if (!shared)
		printf("[No allocations in a shared page, check is limited.]");

	for (i = 0; i < ARRAY_SIZE(p); i++)
		if (p[i] && !is_locked(p[i])) {
			printf("[Allocation %u lost memory lock.]", i);
			goto out;
		}

	/*
	 * An allocation can cross a page boundary and keep also the next
	 * page locked, so check locked pages only if all are released.
	 */
	for (i = 0; i < ARRAY_SIZE(p); i++) {
		crypt_safe_free(p[i]);
		p[i] = NULL;
	}

	pages = locked_count();
	if (pages) {
		printf("[%u pages remain locked.]", pages);
		goto out;
	}

	r = EXIT_SUCCESS;
out:
	for (i = 0; i < ARRAY_SIZE(p); i++)
		crypt_safe_free(p[i]);
	return r;
}

/*
 * Allocation over several pages, small allocations around.
 */
static int test_lock_multi_page(void)
{
	char *small1, *small2, *big;
	int r = EXIT_FAILURE;

	small1 = crypt_safe_alloc(SMALL_SIZE);
	big = crypt_safe_alloc(4 * pagesize);
	small2 = crypt_safe_alloc(SMALL_SIZE);
	if (!small1 || !big || !small2)
		goto out;

	if (!is_locked(big) || !is_locked(big + 2 * pagesize) ||
	    !is_locked(big + 4 * pagesize - 1))
		goto out;

	big = crypt_safe_realloc(big, 8 * pagesize);
	if (!big || !is_locked(big) || !is_locked(big + 8 * pagesize - 1) ||
	    !is_locked(small1) || !is_locked(small2))
		goto out;

	crypt_safe_free(big);

	/* a page in the middle is never shared */
	if (is_locked(big + 4 * pagesize)) {
		printf("[Released pages remain locked.]");
		big = NULL;
		goto out;
	}
	big = NULL;

	if (!is_locked(small1) || !is_locked(small2)) {
		printf("[Allocation lost memory lock.]");
		goto out;
	}

	r = EXIT_SUCCESS;
out:
	crypt_safe_free(small1);
	crypt_safe_free(small2);
	crypt_safe_free(big);
	return r;
}

/*
 * Many allocations, each in a different page. No page can remain locked
 * if all allocations are released, in whatever order it happens.
 */
static int test_lock_many_pages(void)
{
	static char *p[PAGES_ALLOCS];
	static void *filler[PAGES_ALLOCS];
	unsigned int i, pages;
	int r = EXIT_FAILURE;

	if (locked_count()) {
		printf("[Pages remain locked before test.]");
		return EXIT_FAILURE;
	}

	/* A filler of page size moves the next allocation to another page. */
	for (i = 0; i < ARRAY_SIZE(p); i++) {
		p[i] = crypt_safe_alloc(SMALL_SIZE);
		filler[i] = malloc(pagesize);
		if (!p[i] || !filler[i])
			goto out;
	}

	pages = locked_count();
	if (pages < ARRAY_SIZE(p) / 2)
		printf("[Only %u locked pages, check is limited.]", pages);

	/* Free every second allocation, the rest must remain locked. */
	for (i = 0; i < ARRAY_SIZE(p); i += 2) {
		crypt_safe_free(p[i]);
		p[i] = NULL;
	}

	for (i = 1; i < ARRAY_SIZE(p); i += 2)
		if (!is_locked(p[i])) {
			printf("[Allocation %u lost memory lock.]", i);
			goto out;
		}

	/* Use released pages again. */
	for (i = 0; i < ARRAY_SIZE(p); i += 4) {
		p[i] = crypt_safe_alloc(SMALL_SIZE);
		if (!p[i] || !is_locked(p[i]))
			goto out;
	}

	for (i = ARRAY_SIZE(p); i > 0; i--) {
		crypt_safe_free(p[i - 1]);
		p[i - 1] = NULL;
	}

	pages = locked_count();
	if (pages) {
		printf("[%u pages remain locked.]", pages);
		goto out;
	}

	r = EXIT_SUCCESS;
out:
	for (i = 0; i < ARRAY_SIZE(p); i++) {
		crypt_safe_free(p[i]);
		p[i] = NULL;
		free(filler[i]);
		filler[i] = NULL;
	}
	return r;
}

/*
 * Threads allocate and release memory in shared slots, so an allocation
 * is often released by another thread while its page is in use.
 */
static void *thread_slots[THREAD_SLOTS];
static pthread_mutex_t thread_slots_mutex = PTHREAD_MUTEX_INITIALIZER;

static void *thread_worker(void *arg)
{
	unsigned int seed = (unsigned int)(uintptr_t)arg, i, slot;
	void *p, *old;

	for (i = 0; i < THREAD_LOOPS; i++) {
		slot = rand_r(&seed) % THREAD_SLOTS;

		p = crypt_safe_alloc(1 + rand_r(&seed) % 256);
		if (p && (i % 1000) == 0)
			p = crypt_safe_realloc(p, 2 * pagesize);
		if (!p)
			return arg;

		pthread_mutex_lock(&thread_slots_mutex);
		old = thread_slots[slot];
		thread_slots[slot] = p;
		pthread_mutex_unlock(&thread_slots_mutex);

		crypt_safe_free(old);
	}

	return NULL;
}

static int test_lock_threads(void)
{
	pthread_t th[THREADS];
	unsigned int i, started;
	void *ret;
	int r = EXIT_SUCCESS;

	for (started = 0; started < THREADS; started++)
		if (pthread_create(&th[started], NULL, thread_worker, (void *)(uintptr_t)(started + 1)))
			break;

	if (started != THREADS)
		r = EXIT_FAILURE;

	for (i = 0; i < started; i++)
		if (pthread_join(th[i], &ret) || ret)
			r = EXIT_FAILURE;

	for (i = 0; i < THREAD_SLOTS; i++) {
		if (r == EXIT_SUCCESS && thread_slots[i] && !is_locked(thread_slots[i])) {
			printf("[Allocation %u lost memory lock.]", i);
			r = EXIT_FAILURE;
		}
		crypt_safe_free(thread_slots[i]);
		thread_slots[i] = NULL;
	}

	if (r == EXIT_SUCCESS && locked_count()) {
		printf("[%u pages remain locked.]", locked_count());
		r = EXIT_FAILURE;
	}

	return r;
}

static void __attribute__((noreturn)) exit_test(const char *msg, int r)
{
	if (msg)
		printf("%s\n", msg);
	exit(r);
}

int main(__attribute__ ((unused)) int argc, __attribute__ ((unused))char *argv[])
{
	long ps;

	setvbuf(stdout, NULL, _IONBF, 0);

#ifndef NO_CRYPTSETUP_PATH
	if (getenv("CRYPTSETUP_PATH")) {
		printf("Cannot run this test with CRYPTSETUP_PATH set.\n");
		exit(77);
	}
#endif
	ps = sysconf(_SC_PAGESIZE);
	if (ps <= 0)
		exit_test("Cannot get page size.", EXIT_FAILURE);
	pagesize = (size_t)ps;

	if (test_alloc())
		exit_test("Safe memory allocation test failed.", EXIT_FAILURE);

	if (test_lock_shared_page())
		exit_test("Memory lock in shared page test failed.", EXIT_FAILURE);

	if (test_lock_multi_page())
		exit_test("Memory lock of several pages test failed.", EXIT_FAILURE);

	if (test_lock_many_pages())
		exit_test("Memory lock in many pages test failed.", EXIT_FAILURE);

	if (test_lock_threads())
		exit_test("Memory lock in threads test failed.", EXIT_FAILURE);

	exit_test(NULL, EXIT_SUCCESS);
}

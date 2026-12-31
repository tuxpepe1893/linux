#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only OR MIT
"""Run the firmware-27 late display stop's RTKit arm, check, drain and atomic idle against a fake mailbox.

The bodies of apple_rtkit_v27_live(), apple_rtkit_v27_disarm(), apple_rtkit_v27_arm(),
apple_rtkit_v27_check() and apple_rtkit_v27_idle_atomic() are compiled from
drivers/soc/apple/rtkit-v27-late.c; apple_rtkit_v27_rx_drained(),
apple_rtkit_saved_job_done(), apple_rtkit_sync_ack_work(), apple_rtkit_oslog_owed_msg()
and apple_rtkit_notification_msg() are compiled from drivers/soc/apple/rtkit.c; the scope
and RTKit constants come from rtkit-internal.h and rtkit.c. The fake firmware answers the
AP and IOP power-state requests and can put system notifications or application traffic into
the receive queue at any point.

Cases: before the commit a pending message refuses (kept for the disarm); after the commit
the check leaves it in the mailbox and the stop completes; traffic during the stop's wait is
either acknowledged inline or deferred in order; unexpected management, crashlog and
application messages fail the stop; no answer still times out; a full FIFO still fails;
concurrent pthread state transitions during apple_mbox_hold_rx() fail post-hold arm
revalidation with clean unwind; controlled pthread worker-completion interleavings prove
apple_rtkit_v27_rx_drained(), apple_rtkit_v27_arm() and apple_rtkit_v27_check() always catch
a worker recording v27_rx_failed before release-decrementing v27_jobs.

Mutations: --consume-committed (the committed check consumes and refuses as before),
--fail-foreign (the stop fails on any foreign message as before),
--sample-failed-before-acquire (samples v27_rx_failed before atomic_read_acquire(v27_jobs)).
"""
from pathlib import Path
import argparse
import re
import subprocess
import sys
import tempfile

ap = argparse.ArgumentParser()
ap.add_argument('--out')
ap.add_argument('--consume-committed', action='store_true')
ap.add_argument('--fail-foreign', action='store_true')
ap.add_argument('--sample-failed-before-acquire', action='store_true')
args = ap.parse_args()

root = Path(__file__).resolve().parents[2]
late = (root / 'drivers/soc/apple/rtkit-v27-late.c').read_text()
internal = (root / 'drivers/soc/apple/rtkit-internal.h').read_text()
rtkit = (root / 'drivers/soc/apple/rtkit.c').read_text()


def function(src, sig):
    a = src.index(sig)
    a = src.rfind('\n', 0, a) + 1
    b = src.index('\n}', src.index('{', a)) + 2
    return src[a:b]


def scope_struct():
    a = internal.index('struct apple_rtkit_v27_scope {')
    return internal[a:internal.index('};', a) + 2]


consts = [line for line in internal.splitlines()
          if line.startswith("#define APPLE_RTKIT_APP_ENDPOINT_START ")]
for name in ['APPLE_RTKIT_PWR_STATE_IDLE', 'APPLE_RTKIT_PWR_STATE_ON', 'APPLE_RTKIT_EP_MGMT',
             'APPLE_RTKIT_EP_CRASHLOG', 'APPLE_RTKIT_EP_SYSLOG', 'APPLE_RTKIT_EP_OSLOG',
             'APPLE_RTKIT_EP_IOREPORT',
             'APPLE_RTKIT_MGMT_SET_IOP_PWR_STATE', 'APPLE_RTKIT_MGMT_SET_IOP_PWR_STATE_ACK',
             'APPLE_RTKIT_MGMT_SET_AP_PWR_STATE', 'APPLE_RTKIT_MGMT_SET_AP_PWR_STATE_ACK',
             'APPLE_RTKIT_MGMT_IDLE_NOTIFY']:
    m = re.search(r'\b' + name + r' = (0x[0-9a-fA-F]+|[0-9]+),', internal)
    consts.append(f'#define {name} {m.group(1)}')
for name in ['APPLE_RTKIT_MGMT_TYPE', 'APPLE_RTKIT_MGMT_PWR_STATE', 'APPLE_RTKIT_SYSLOG_TYPE',
             'APPLE_RTKIT_SYSLOG_LOG', 'APPLE_RTKIT_OSLOG_TYPE', 'APPLE_RTKIT_OSLOG_LOG',
             'APPLE_RTKIT_IOREPORT_UNKNOWN1', 'APPLE_RTKIT_IOREPORT_UNKNOWN2']:
    m = re.search(r'#define ' + name + r' (.+)', internal + rtkit)
    consts.append(f'#define {name} {m.group(1)}')

pre = r'''
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8; typedef uint32_t u32; typedef uint64_t u64;
#define GENMASK_ULL(h, l) (((~0ULL) << (l)) & (~0ULL >> (63 - (h))))
#define FIELD_PREP(m, v) ((((u64)(v)) << __builtin_ctzll(m)) & (m))
#define FIELD_GET(m, v) ((((u64)(v)) & (m)) >> __builtin_ctzll(m))
#define READ_ONCE(x) __atomic_load_n(&(x), __ATOMIC_RELAXED)
#define WRITE_ONCE(x, v) __atomic_store_n(&(x), (v), __ATOMIC_RELAXED)
#define container_of(ptr, type, member) \
	((type *)((char *)(ptr) - offsetof(type, member)))
#define IS_ENABLED(x) 1
#define GFP_KERNEL 0
#define kzalloc(sz, gfp) calloc(1, (sz))
#define kfree(p) free(p)
#define dma_wmb() ((void)0)
#define dma_rmb() ((void)0)
#define dev_err_ratelimited(dev, fmt, ...) do { (void)(dev); } while (0)
#define EXPORT_SYMBOL_GPL(x)
struct module { int refs; };
struct device_driver { struct module *owner; };
struct device { struct device_driver *driver; int refs; };
struct mutex { bool locked; };
struct work_struct { int dummy; };
struct completion;
typedef struct { int counter; } atomic_t;
static void atomic_set(atomic_t *v, int i)
{
	__atomic_store_n(&v->counter, i, __ATOMIC_RELAXED);
}
static int atomic_read(const atomic_t *v)
{
	return __atomic_load_n(&v->counter, __ATOMIC_RELAXED);
}
static void atomic_inc(atomic_t *v)
{
	__atomic_fetch_add(&v->counter, 1, __ATOMIC_RELAXED);
}
static int atomic_dec_return_release(atomic_t *v)
{
	return __atomic_sub_fetch(&v->counter, 1, __ATOMIC_RELEASE);
}
static bool mutex_trylock(struct mutex *m) { if (m->locked) return false; m->locked = true; return true; }
static void mutex_unlock(struct mutex *m) { assert(m->locked); m->locked = false; }
static bool try_module_get(struct module *m) { m->refs++; return true; }
static void module_put(struct module *m) { assert(m->refs > 0); m->refs--; }
static void get_device(struct device *d) { d->refs++; }
static void put_device(struct device *d) { assert(d->refs > 0); d->refs--; }
struct apple_mbox_msg { u64 msg0; u32 msg1; };
#define FIFO_N 64
#define DECLARE_KFIFO(n, t, sz) struct { t buf[sz]; unsigned in, out; } n
#define INIT_KFIFO(f) do { (f).in = 0; (f).out = 0; } while (0)
#define kfifo_len(f) (__atomic_load_n(&(f)->in, __ATOMIC_ACQUIRE) - __atomic_load_n(&(f)->out, __ATOMIC_ACQUIRE))
#define kfifo_is_empty(f) (kfifo_len(f) == 0)
#define kfifo_is_full(f) (kfifo_len(f) == FIFO_N)
#define kfifo_put(f, v) ({ \
	unsigned __in = __atomic_load_n(&(f)->in, __ATOMIC_RELAXED); \
	unsigned __out = __atomic_load_n(&(f)->out, __ATOMIC_ACQUIRE); \
	int __ok = (__in - __out < FIFO_N); \
	if (__ok) { \
		(f)->buf[__in % FIFO_N] = (v); \
		__atomic_store_n(&(f)->in, __in + 1, __ATOMIC_RELEASE); \
	} \
	__ok; \
})
#define kfifo_get(f, p) ({ \
	unsigned __in = __atomic_load_n(&(f)->in, __ATOMIC_ACQUIRE); \
	unsigned __out = __atomic_load_n(&(f)->out, __ATOMIC_RELAXED); \
	int __ok = (__in != __out); \
	if (__ok) { \
		*(p) = (f)->buf[__out % FIFO_N]; \
		__atomic_store_n(&(f)->out, __out + 1, __ATOMIC_RELEASE); \
	} \
	__ok; \
})
#define QN 256
struct worker_gate {
	pthread_mutex_t lock;
	pthread_cond_t cv;
	bool pause;
	bool entered;
	bool proceed;
	bool running;
	int send_ret;
	pthread_t tid;
};
struct apple_mbox {
	struct device *dev;
	struct mutex lifecycle_lock;
	void *cookie;
	void (*rx)(struct apple_mbox *, struct apple_mbox_msg, void *);
	int irq_recv_not_empty;
	bool removing, active;
	struct apple_mbox_msg rx_q[QN]; unsigned rx_in, rx_out;
	struct apple_mbox_msg tx[QN]; unsigned tx_n;
	bool recv_enabled;
	bool rx_held;
};
struct apple_rtkit {
	struct device *dev;
	struct apple_mbox *mbox;
	bool crashed, shutting_down, strict_idle_poisoned, oslog_echo, silent;
	atomic_t v27_jobs;
	bool v27_rx_failed;
	u64 oslog_owed;
	unsigned ap_power_state, iop_power_state;
	struct {
		bool tracked;
		atomic_t jobs;
		DECLARE_KFIFO(deferred, struct apple_mbox_msg, 64);
	} m5_saved;
	DECLARE_KFIFO(sync_ack_fifo, struct apple_mbox_msg, 64);
	struct work_struct sync_ack_work;
	unsigned ticks, inject_at, injected;
	struct apple_mbox_msg inject[8]; unsigned ninject;
	void (*on_hold_rx)(struct apple_rtkit *);
	void (*before_jobs_acquire)(struct apple_rtkit *);
	struct worker_gate *gate;
	unsigned replayed;
};
'''
consts_c = '\n'.join(consts) + '\n'
fake = r'''
static bool irqs_disabled(void) { return true; }
static struct apple_rtkit *cur;
static int atomic_read_acquire(const atomic_t *v)
{
	if (cur && v == &cur->v27_jobs && cur->before_jobs_acquire)
		cur->before_jobs_acquire(cur);
	return __atomic_load_n(&v->counter, __ATOMIC_ACQUIRE);
}
static void apple_rtkit_rx(struct apple_mbox *b, struct apple_mbox_msg m, void *cookie)
{
	(void)b; (void)m; (void)cookie;
}
static int apple_rtkit_send_message(struct apple_rtkit *rtk, u8 ep, u64 message,
				    struct completion *completion, bool atomic)
{
	struct worker_gate *g = rtk->gate;

	(void)ep; (void)message; (void)completion; (void)atomic;
	if (!g)
		return 0;
	if (g->pause) {
		pthread_mutex_lock(&g->lock);
		g->entered = true;
		pthread_cond_broadcast(&g->cv);
		while (!g->proceed)
			pthread_cond_wait(&g->cv, &g->lock);
		pthread_mutex_unlock(&g->lock);
	}
	return g->send_ret;
}
static bool apple_mbox_poll_one_supported(struct apple_mbox *b) { (void)b; return true; }
static void apple_mbox_hold_rx(struct apple_mbox *b)
{
	assert(!b->rx_held);
	b->rx_held = true;
	if (cur && cur->on_hold_rx)
		cur->on_hold_rx(cur);
}
static void apple_mbox_release_rx(struct apple_mbox *b)
{
	assert(b->rx_held);
	b->rx_held = false;
}
static void apple_rtkit_replay(struct apple_rtkit *rtk, struct apple_mbox_msg msg, bool atomic)
{
	(void)msg; (void)atomic;
	rtk->replayed++;
}
static void push(struct apple_mbox *b, u32 ep, u64 msg0)
{
	b->rx_q[b->rx_in++ % QN] = (struct apple_mbox_msg){ .msg0 = msg0, .msg1 = ep };
}
static void udelay(unsigned us)
{
	(void)us;
	if (++cur->ticks == cur->inject_at)
		for (unsigned i = 0; i < cur->ninject; i++, cur->injected++)
			push(cur->mbox, cur->inject[i].msg1, cur->inject[i].msg0);
}
static void apple_mbox_set_recv_enabled(struct apple_mbox *b, bool on) { b->recv_enabled = on; }
static int apple_mbox_recv_nowait(struct apple_mbox *b, struct apple_mbox_msg *m)
{
	if (b->removing || !b->active)
		return -ENODEV;
	if (b->rx_in == b->rx_out)
		return 0;
	*m = b->rx_q[b->rx_out++ % QN];
	return 1;
}
/* The firmware: answers each power-state request, IOP idle followed by its notice. */
static int apple_mbox_send_nowait(struct apple_mbox *b, struct apple_mbox_msg m)
{
	u8 type = FIELD_GET(APPLE_RTKIT_MGMT_TYPE, m.msg0);
	u64 st = FIELD_GET(APPLE_RTKIT_MGMT_PWR_STATE, m.msg0);

	b->tx[b->tx_n++] = m;
	if (cur->silent || m.msg1 != APPLE_RTKIT_EP_MGMT)
		return 0;
	if (type == APPLE_RTKIT_MGMT_SET_AP_PWR_STATE)
		push(b, 0, FIELD_PREP(APPLE_RTKIT_MGMT_TYPE, APPLE_RTKIT_MGMT_SET_AP_PWR_STATE_ACK) | st);
	if (type == APPLE_RTKIT_MGMT_SET_IOP_PWR_STATE) {
		push(b, 0, FIELD_PREP(APPLE_RTKIT_MGMT_TYPE, APPLE_RTKIT_MGMT_SET_IOP_PWR_STATE_ACK) | st);
		push(b, 0, FIELD_PREP(APPLE_RTKIT_MGMT_TYPE, APPLE_RTKIT_MGMT_IDLE_NOTIFY));
	}
	return 0;
}
'''

main = r'''
static struct module fake_mod;
static struct device_driver fake_drv = { .owner = &fake_mod };
static struct device fake_dev = { .driver = &fake_drv };
static struct apple_mbox mb;
static struct apple_rtkit rk;
static struct apple_rtkit_v27_scope sc;
static void reset(void)
{
	memset(&fake_mod, 0, sizeof(fake_mod));
	fake_dev.refs = 0;
	memset(&mb, 0, sizeof(mb)); memset(&rk, 0, sizeof(rk)); memset(&sc, 0, sizeof(sc));
	mb.dev = &fake_dev; mb.cookie = &rk; mb.rx = apple_rtkit_rx;
	mb.active = mb.recv_enabled = true;
	rk.dev = &fake_dev;
	rk.mbox = &mb; rk.ap_power_state = rk.iop_power_state = APPLE_RTKIT_PWR_STATE_ON;
	atomic_set(&rk.v27_jobs, 0);
	atomic_set(&rk.m5_saved.jobs, 0);
	INIT_KFIFO(rk.sync_ack_fifo);
	INIT_KFIFO(rk.m5_saved.deferred);
	sc.rtk = &rk; sc.held = true; INIT_KFIFO(sc.deferred);
	cur = &rk;
}
static void race_crash(struct apple_rtkit *r) { WRITE_ONCE(r->crashed, true); }
static void race_ap_idle(struct apple_rtkit *r) { WRITE_ONCE(r->ap_power_state, APPLE_RTKIT_PWR_STATE_IDLE); }
static void race_iop_idle(struct apple_rtkit *r) { WRITE_ONCE(r->iop_power_state, APPLE_RTKIT_PWR_STATE_IDLE); }
static void race_shutdown(struct apple_rtkit *r) { WRITE_ONCE(r->shutting_down, true); }
static void race_poison(struct apple_rtkit *r) { WRITE_ONCE(r->strict_idle_poisoned, true); }

struct irq_race_ctx {
	struct apple_rtkit *rtk;
	void (*fn)(struct apple_rtkit *);
	pthread_mutex_t lock;
	pthread_cond_t cv;
	bool go;
	pthread_t tid;
};
static struct irq_race_ctx *active_irq_race;
static void *irq_race_thread(void *arg)
{
	struct irq_race_ctx *ctx = arg;

	pthread_mutex_lock(&ctx->lock);
	while (!ctx->go)
		pthread_cond_wait(&ctx->cv, &ctx->lock);
	pthread_mutex_unlock(&ctx->lock);
	ctx->fn(ctx->rtk);
	return NULL;
}
static void hold_syncs_irq_race(struct apple_rtkit *r)
{
	struct irq_race_ctx *ctx = active_irq_race;

	(void)r;
	assert(ctx != NULL);
	pthread_mutex_lock(&ctx->lock);
	ctx->go = true;
	pthread_cond_broadcast(&ctx->cv);
	pthread_mutex_unlock(&ctx->lock);
	/* Models disable_irq() synchronizing an in-flight RX IRQ handler. */
	assert(pthread_join(ctx->tid, NULL) == 0);
}

#define SYSLOG_LINE (FIELD_PREP(APPLE_RTKIT_SYSLOG_TYPE, APPLE_RTKIT_SYSLOG_LOG) | 0x12)
#define APP_MSG 0x123456789aULL

static void gate_init(struct worker_gate *g, int send_ret, bool pause)
{
	memset(g, 0, sizeof(*g));
	assert(pthread_mutex_init(&g->lock, NULL) == 0);
	assert(pthread_cond_init(&g->cv, NULL) == 0);
	g->send_ret = send_ret;
	g->pause = pause;
}
static void gate_release_and_join(struct worker_gate *g)
{
	if (!g->running)
		return;
	pthread_mutex_lock(&g->lock);
	g->proceed = true;
	pthread_cond_broadcast(&g->cv);
	pthread_mutex_unlock(&g->lock);
	assert(pthread_join(g->tid, NULL) == 0);
	g->running = false;
}
static void gate_destroy(struct worker_gate *g)
{
	gate_release_and_join(g);
	pthread_cond_destroy(&g->cv);
	pthread_mutex_destroy(&g->lock);
}
static void *sync_ack_worker_thread(void *arg)
{
	struct apple_rtkit *r = arg;

	apple_rtkit_sync_ack_work(&r->sync_ack_work);
	return NULL;
}
static void start_paused_sync_ack_worker(struct apple_rtkit *r, struct worker_gate *g,
					 int send_ret)
{
	struct apple_mbox_msg msg = { .msg0 = SYSLOG_LINE, .msg1 = APPLE_RTKIT_EP_SYSLOG };

	gate_init(g, send_ret, true);
	r->gate = g;
	assert(kfifo_put(&r->sync_ack_fifo, msg) == 1);
	atomic_inc(&r->v27_jobs);
	g->running = true;
	assert(pthread_create(&g->tid, NULL, sync_ack_worker_thread, r) == 0);

	pthread_mutex_lock(&g->lock);
	while (!g->entered)
		pthread_cond_wait(&g->cv, &g->lock);
	pthread_mutex_unlock(&g->lock);
	/* FIFO is now drained; only v27_jobs==1 stands between caller and send failure. */
	assert(kfifo_is_empty(&r->sync_ack_fifo));
	assert(atomic_read(&r->v27_jobs) == 1);
	assert(!READ_ONCE(r->v27_rx_failed));
}
static void release_worker_before_acquire(struct apple_rtkit *r)
{
	r->before_jobs_acquire = NULL;
	gate_release_and_join(r->gate);
}
static struct worker_gate hold_gate;
static void hold_starts_failing_worker_race(struct apple_rtkit *r)
{
	start_paused_sync_ack_worker(r, &hold_gate, -EIO);
	r->before_jobs_acquire = release_worker_before_acquire;
}
static void hold_starts_inflight_ok_worker(struct apple_rtkit *r)
{
	start_paused_sync_ack_worker(r, &hold_gate, 0);
}
static void *crash_worker_thread(void *arg)
{
	struct apple_rtkit *r = arg;
	struct worker_gate *g = r->gate;

	pthread_mutex_lock(&g->lock);
	g->entered = true;
	pthread_cond_broadcast(&g->cv);
	while (!g->proceed)
		pthread_cond_wait(&g->cv, &g->lock);
	pthread_mutex_unlock(&g->lock);

	WRITE_ONCE(r->crashed, true);
	apple_rtkit_saved_job_done(r);
	return NULL;
}
static void hold_starts_crashing_worker_race(struct apple_rtkit *r)
{
	gate_init(&hold_gate, 0, true);
	r->gate = &hold_gate;
	atomic_inc(&r->v27_jobs);
	hold_gate.running = true;
	assert(pthread_create(&hold_gate.tid, NULL, crash_worker_thread, r) == 0);
	pthread_mutex_lock(&hold_gate.lock);
	while (!hold_gate.entered)
		pthread_cond_wait(&hold_gate.cv, &hold_gate.lock);
	pthread_mutex_unlock(&hold_gate.lock);
	r->before_jobs_acquire = release_worker_before_acquire;
}
static void stopped_ok(void)
{
	assert(sc.stopped && !sc.failed && !rk.strict_idle_poisoned && !mb.recv_enabled);
	assert(rk.ap_power_state == APPLE_RTKIT_PWR_STATE_IDLE);
	assert(rk.iop_power_state == APPLE_RTKIT_PWR_STATE_IDLE);
}
int main(void)
{
	struct apple_mbox_msg m;

	/* Before the commit: a pending log line refuses the sleep and is kept for the disarm. */
	reset(); push(&mb, APPLE_RTKIT_EP_SYSLOG, SYSLOG_LINE);
	assert(apple_rtkit_v27_check(&sc, false) == -EAGAIN);
	assert(kfifo_len(&sc.deferred) == 1 && mb.rx_in == mb.rx_out);
	reset();
	assert(apple_rtkit_v27_check(&sc, false) == 0 && apple_rtkit_v27_check(&sc, true) == 0);

	/* After the commit: the log line stays in the mailbox and the stop answers it. */
	reset(); push(&mb, APPLE_RTKIT_EP_SYSLOG, SYSLOG_LINE);
	assert(apple_rtkit_v27_check(&sc, true) == 0);
	assert(kfifo_len(&sc.deferred) == 0 && mb.rx_in != mb.rx_out);
	assert(apple_rtkit_v27_idle_atomic(&sc) == 0);
	stopped_ok();
	assert(!kfifo_get(&sc.deferred, &m));
	{
		unsigned echoes = 0;
		for (unsigned i = 0; i < mb.tx_n; i++)
			echoes += mb.tx[i].msg1 == APPLE_RTKIT_EP_SYSLOG &&
				  mb.tx[i].msg0 == SYSLOG_LINE;
		assert(echoes == 1);
	}

	/* Other system messages are retained in FIFO order. */
	reset(); rk.inject_at = 1; rk.ninject = 2;
	rk.inject[0] = (struct apple_mbox_msg){ .msg0 = 0, .msg1 = APPLE_RTKIT_EP_SYSLOG };
	rk.inject[1] = (struct apple_mbox_msg){ .msg0 = 0, .msg1 = APPLE_RTKIT_EP_IOREPORT };
	assert(apple_rtkit_v27_idle_atomic(&sc) == 0);
	stopped_ok(); assert(rk.injected == 2);
	assert(kfifo_get(&sc.deferred, &m) && m.msg1 == APPLE_RTKIT_EP_SYSLOG);
	assert(kfifo_get(&sc.deferred, &m) && m.msg1 == APPLE_RTKIT_EP_IOREPORT);
	assert(!kfifo_get(&sc.deferred, &m));

	/* Application RPCs invalidate the stop. */
	reset(); push(&mb, APPLE_RTKIT_APP_ENDPOINT_START, APP_MSG);
	assert(apple_rtkit_v27_idle_atomic(&sc) == -EPROTO);
	assert(sc.failed && !sc.stopped && rk.strict_idle_poisoned);

	/* An owed OSLOG counter is still echoed, not deferred. */
	reset(); rk.oslog_echo = true;
	push(&mb, APPLE_RTKIT_EP_OSLOG, FIELD_PREP(APPLE_RTKIT_OSLOG_TYPE, APPLE_RTKIT_OSLOG_LOG) | 7);
	assert(apple_rtkit_v27_idle_atomic(&sc) == 0);
	stopped_ok(); assert(kfifo_len(&sc.deferred) == 0);
	{
		bool echoed = false;
		for (unsigned i = 0; i < mb.tx_n; i++)
			echoed |= mb.tx[i].msg1 == APPLE_RTKIT_EP_OSLOG;
		assert(echoed);
	}

	/* A management message off the handshake, or a crashlog: still no stop. */
	reset(); push(&mb, APPLE_RTKIT_EP_MGMT,
		FIELD_PREP(APPLE_RTKIT_MGMT_TYPE, APPLE_RTKIT_MGMT_SET_IOP_PWR_STATE_ACK) |
		APPLE_RTKIT_PWR_STATE_ON);
	assert(apple_rtkit_v27_idle_atomic(&sc) == -EPROTO);
	assert(sc.failed && !sc.stopped && rk.strict_idle_poisoned && kfifo_len(&sc.deferred) == 1);
	reset(); push(&mb, APPLE_RTKIT_EP_CRASHLOG, 0x1ULL << 52);
	assert(apple_rtkit_v27_idle_atomic(&sc) == -EPROTO);
	assert(sc.failed && !sc.stopped && rk.strict_idle_poisoned);

	/* No answer: the 100 ms budget still ends in a failure. */
	reset(); rk.silent = true;
	assert(apple_rtkit_v27_idle_atomic(&sc) == -ETIMEDOUT);
	assert(sc.failed && !sc.stopped && rk.strict_idle_poisoned && mb.recv_enabled);

	/* A full FIFO: nothing more is consumed, the stop fails. */
	reset();
	for (unsigned i = 0; i < FIFO_N; i++)
		push(&mb, APPLE_RTKIT_EP_SYSLOG, 0);
	assert(apple_rtkit_v27_idle_atomic(&sc) == -ENOBUFS);
	assert(sc.failed && !sc.stopped && kfifo_is_full(&sc.deferred));
	assert(apple_rtkit_v27_check(&sc, true) == -EBUSY);

	/* Production apple_rtkit_v27_rx_drained() checks every pending/failed condition. */
	{
		struct apple_mbox_msg msg = { .msg0 = SYSLOG_LINE, .msg1 = APPLE_RTKIT_EP_SYSLOG };

		reset();
		assert(apple_rtkit_v27_rx_drained(&rk));

		atomic_set(&rk.v27_jobs, 1);
		assert(!apple_rtkit_v27_rx_drained(&rk));
		atomic_set(&rk.v27_jobs, 0);

		WRITE_ONCE(rk.v27_rx_failed, true);
		assert(!apple_rtkit_v27_rx_drained(&rk));
		WRITE_ONCE(rk.v27_rx_failed, false);

		assert(kfifo_put(&rk.sync_ack_fifo, msg) == 1);
		assert(!apple_rtkit_v27_rx_drained(&rk));
		assert(kfifo_get(&rk.sync_ack_fifo, &m) == 1);

		assert(kfifo_put(&rk.m5_saved.deferred, msg) == 1);
		assert(!apple_rtkit_v27_rx_drained(&rk));
		assert(kfifo_get(&rk.m5_saved.deferred, &m) == 1);

		WRITE_ONCE(rk.oslog_owed, 0x10ULL);
		assert(!apple_rtkit_v27_rx_drained(&rk));
		WRITE_ONCE(rk.oslog_owed, 0ULL);
		assert(apple_rtkit_v27_rx_drained(&rk));
	}

	/* R7-13 / R8-20: concurrent pthread RX transitions synchronized by apple_mbox_hold_rx()
	 * must fail post-hold arm revalidation and cleanly unwind hold, lifecycle_lock, and refs. */
	{
		void (*races[])(struct apple_rtkit *) = {
			race_crash, race_ap_idle, race_iop_idle, race_shutdown, race_poison
		};
		for (unsigned i = 0; i < sizeof(races) / sizeof(races[0]); i++) {
			struct apple_rtkit_v27_scope *armed = (void *)0xdeadbeefULL;
			struct irq_race_ctx ctx = { .rtk = &rk, .fn = races[i] };

			reset();
			assert(pthread_mutex_init(&ctx.lock, NULL) == 0);
			assert(pthread_cond_init(&ctx.cv, NULL) == 0);
			active_irq_race = &ctx;
			rk.on_hold_rx = hold_syncs_irq_race;
			assert(pthread_create(&ctx.tid, NULL, irq_race_thread, &ctx) == 0);

			assert(apple_rtkit_v27_arm(&rk, &armed) == -EBUSY);
			assert(armed == (void *)0xdeadbeefULL);
			assert(!mb.rx_held && !mb.lifecycle_lock.locked);
			assert(fake_mod.refs == 0 && fake_dev.refs == 0);

			active_irq_race = NULL;
			pthread_cond_destroy(&ctx.cv);
			pthread_mutex_destroy(&ctx.lock);
		}
		/* Happy path arm + disarm releases hold, lifecycle_lock, and refs cleanly. */
		struct apple_rtkit_v27_scope *armed = NULL;

		reset();
		assert(apple_rtkit_v27_arm(&rk, &armed) == 0 && armed != NULL);
		assert(mb.rx_held && mb.lifecycle_lock.locked);
		assert(fake_mod.refs == 1 && fake_dev.refs == 1);
		assert(apple_rtkit_v27_disarm(armed, false) == 0);
		assert(!mb.rx_held && !mb.lifecycle_lock.locked);
		assert(fake_mod.refs == 0 && fake_dev.refs == 0);
	}

	/* R8-18 / R8-20: controlled pthread worker-completion interleaving on
	 * apple_rtkit_v27_rx_drained() directly. A worker recording v27_rx_failed
	 * immediately before release-decrementing v27_jobs to 0 MUST be observed. */
	{
		struct worker_gate g;

		reset();
		start_paused_sync_ack_worker(&rk, &g, -EIO);
		rk.before_jobs_acquire = release_worker_before_acquire;
		assert(!apple_rtkit_v27_rx_drained(&rk));
		assert(!g.running && atomic_read(&rk.v27_jobs) == 0);
		assert(READ_ONCE(rk.v27_rx_failed));
		gate_destroy(&g);
	}

	/* R8-18 / R8-20: same worker-completion race inside apple_rtkit_v27_arm()
	 * post-hold revalidation must reject arm and unwind all state cleanly. */
	{
		struct apple_rtkit_v27_scope *armed = (void *)0xdeadbeefULL;

		reset();
		rk.on_hold_rx = hold_starts_failing_worker_race;
		assert(apple_rtkit_v27_arm(&rk, &armed) == -EBUSY);
		assert(armed == (void *)0xdeadbeefULL);
		assert(!mb.rx_held && !mb.lifecycle_lock.locked);
		assert(fake_mod.refs == 0 && fake_dev.refs == 0);
		assert(!hold_gate.running && atomic_read(&rk.v27_jobs) == 0);
		assert(READ_ONCE(rk.v27_rx_failed));
		gate_destroy(&hold_gate);
	}

	/* R8-18 / R8-20: same worker-completion race inside apple_rtkit_v27_check(). */
	{
		struct worker_gate g;

		reset();
		start_paused_sync_ack_worker(&rk, &g, -EIO);
		rk.before_jobs_acquire = release_worker_before_acquire;
		assert(apple_rtkit_v27_check(&sc, true) == -EBUSY);
		assert(!g.running && atomic_read(&rk.v27_jobs) == 0);
		assert(READ_ONCE(rk.v27_rx_failed));
		gate_destroy(&g);
	}

	/* R8-18: worker-published crash before release-decrementing v27_jobs to 0
	 * is acquired by apple_rtkit_v27_rx_drained() before apple_rtkit_v27_live(). */
	{
		struct apple_rtkit_v27_scope *armed = (void *)0xdeadbeefULL;

		reset();
		rk.on_hold_rx = hold_starts_crashing_worker_race;
		assert(apple_rtkit_v27_arm(&rk, &armed) == -EBUSY);
		assert(armed == (void *)0xdeadbeefULL);
		assert(!mb.rx_held && !mb.lifecycle_lock.locked);
		assert(fake_mod.refs == 0 && fake_dev.refs == 0);
		assert(!hold_gate.running && atomic_read(&rk.v27_jobs) == 0);
		assert(READ_ONCE(rk.crashed));
		gate_destroy(&hold_gate);
	}

	/* In-flight worker blocks arm with -EBUSY; once it completes cleanly, arm succeeds. */
	{
		struct apple_rtkit_v27_scope *armed = (void *)0xdeadbeefULL;

		reset();
		rk.on_hold_rx = hold_starts_inflight_ok_worker;
		assert(apple_rtkit_v27_arm(&rk, &armed) == -EBUSY);
		assert(armed == (void *)0xdeadbeefULL);
		assert(!mb.rx_held && !mb.lifecycle_lock.locked);
		assert(fake_mod.refs == 0 && fake_dev.refs == 0);

		gate_release_and_join(&hold_gate);
		assert(atomic_read(&rk.v27_jobs) == 0 && !READ_ONCE(rk.v27_rx_failed));
		gate_destroy(&hold_gate);

		rk.on_hold_rx = NULL;
		armed = NULL;
		assert(apple_rtkit_v27_arm(&rk, &armed) == 0 && armed != NULL);
		assert(apple_rtkit_v27_disarm(armed, false) == 0);
		assert(!mb.rx_held && !mb.lifecycle_lock.locked);
		assert(fake_mod.refs == 0 && fake_dev.refs == 0);
	}

	/* Free-running pthread stress: failing sync_ack_work never lets rx_drained return true. */
	for (unsigned iter = 0; iter < 500; iter++) {
		struct worker_gate g;
		struct apple_mbox_msg msg = { .msg0 = SYSLOG_LINE, .msg1 = APPLE_RTKIT_EP_SYSLOG };

		reset();
		gate_init(&g, -EIO, false);
		rk.gate = &g;
		assert(kfifo_put(&rk.sync_ack_fifo, msg) == 1);
		atomic_inc(&rk.v27_jobs);
		g.running = true;
		assert(pthread_create(&g.tid, NULL, sync_ack_worker_thread, &rk) == 0);
		while (atomic_read(&rk.v27_jobs) != 0)
			assert(!apple_rtkit_v27_rx_drained(&rk));
		assert(!apple_rtkit_v27_rx_drained(&rk));
		assert(pthread_join(g.tid, NULL) == 0);
		g.running = false;
		assert(READ_ONCE(rk.v27_rx_failed));
		assert(!apple_rtkit_v27_rx_drained(&rk));
		gate_destroy(&g);
	}
	return 0;
}
'''


def render_source(*, consume_committed=False, fail_foreign=False,
                  sample_failed_before_acquire=False):
    saved_job_done = function(rtkit, 'static void apple_rtkit_saved_job_done(')
    sync_ack_work = function(rtkit, 'static void apple_rtkit_sync_ack_work(')
    rx_drained = function(rtkit, 'bool apple_rtkit_v27_rx_drained(')
    owed = function(rtkit, 'bool apple_rtkit_oslog_owed_msg(') + '\n' + \
        function(rtkit, 'bool apple_rtkit_notification_msg(')
    live = function(late, 'bool apple_rtkit_v27_live(')
    disarm = function(late, 'int apple_rtkit_v27_disarm(')
    arm = function(late, 'int apple_rtkit_v27_arm(')
    check = function(late, 'int apple_rtkit_v27_check(')
    idle = function(late, 'int apple_rtkit_v27_idle_atomic(')

    if consume_committed:
        old = '\tif (committed)\n\t\treturn 0;\n'
        assert check.count(old) == 1
        check = check.replace(old, '')
    if fail_foreign:
        old = ('\t\t\t\t\t/* Other system messages are replayed on disarm. */\n'
               '\t\t\t\t\tkfifo_put(&s->deferred, msg);\n')
        assert idle.count(old) == 1
        idle = idle.replace(old, old + '\t\t\t\t\tret = -EPROTO;\n'
                                       '\t\t\t\t\tgoto poison;\n')
    if sample_failed_before_acquire:
        old = ('\t\t!atomic_read_acquire(&rtk->v27_jobs) &&\n'
               '\t\t!READ_ONCE(rtk->v27_rx_failed) &&\n')
        new = ('\t\t!READ_ONCE(rtk->v27_rx_failed) &&\n'
               '\t\t!atomic_read_acquire(&rtk->v27_jobs) &&\n')
        assert rx_drained.count(old) == 1
        rx_drained = rx_drained.replace(old, new)

    return (pre + consts_c + scope_struct() + '\n' + fake +
            saved_job_done + '\n' + sync_ack_work + '\n' + rx_drained + '\n' +
            owed + '\n' + live + '\n' + disarm + '\n' + arm + '\n' +
            check + '\n' + idle + '\n' + main)


def build_and_run(out, code, *, quiet=False):
    out.mkdir(parents=True, exist_ok=True)
    c = out / 'rtkit-v27-late.c'
    c.write_text(code)
    exe = out / 'rtkit-v27-late'
    subprocess.run(['clang', '-std=gnu11', '-Wall', '-Werror', '-Wno-unused-function',
                    '-pthread', '-fsanitize=address,undefined', str(c), '-o', str(exe)],
                   check=True)
    if quiet:
        return subprocess.run([str(exe)], capture_output=True).returncode
    return subprocess.run([str(exe)]).returncode


mutating = (args.consume_committed or args.fail_foreign or
            args.sample_failed_before_acquire)
code = render_source(
    consume_committed=args.consume_committed,
    fail_foreign=args.fail_foreign,
    sample_failed_before_acquire=args.sample_failed_before_acquire,
)

if args.out:
    rc = build_and_run(Path(args.out), code)
else:
    with tempfile.TemporaryDirectory() as t:
        rc = build_and_run(Path(t), code)
if rc:
    sys.exit(1)

if not mutating:
    # Negative mutation self-check: sampling v27_rx_failed before
    # atomic_read_acquire(&rtk->v27_jobs) must be caught deterministically.
    mut_code = render_source(sample_failed_before_acquire=True)
    with tempfile.TemporaryDirectory() as t:
        mut_rc = build_and_run(Path(t), mut_code, quiet=True)
    if mut_rc == 0:
        print('FAIL negative mutation survived: --sample-failed-before-acquire',
              file=sys.stderr)
        sys.exit(1)

print('PASS rtkit v27 late stop: committed check leaves a message to the stop, '
      'system traffic deferred in order, notification and OSLOG echoes, '
      'MGMT/crashlog/application/timeout/full FIFO fail, '
      'production rx_drained release/acquire worker race caught (+ negative mutation killed)')

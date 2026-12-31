// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * KUnit tests for the Apple PMP thermal driver
 *
 * They call the functions of the driver itself, on this file's copy of it. The
 * temperatures and the cpufreq policies come from the test, and nothing is
 * published to a GPU.
 */
#include <kunit/test.h>
#include <linux/completion.h>
#include <linux/delay.h>
#include <linux/kobject.h>
#include <linux/mfd/macsmc.h>
#include <linux/platform_device.h>
#include <linux/soc/apple/pmp-telemetry.h>

static u64 pmp_test_gpu_epoch_val;
static unsigned int pmp_test_gpu_pub_level;
static u64 pmp_test_gpu_pub_ns;
static unsigned int pmp_test_gpu_pub_calls;

static int (*pmp_test_smc_info_cb)(struct apple_smc *smc, smc_key key,
				   struct apple_smc_key_info *info);
static int (*pmp_test_smc_read_cb)(struct apple_smc *smc, smc_key key,
				   void *buf, size_t size);

static int pmp_test_smc_get_key_info(struct apple_smc *smc, smc_key key,
				     struct apple_smc_key_info *info)
{
	if (pmp_test_smc_info_cb)
		return pmp_test_smc_info_cb(smc, key, info);
	return apple_smc_get_key_info(smc, key, info);
}

static int pmp_test_smc_read(struct apple_smc *smc, smc_key key,
			     void *buf, size_t size)
{
	if (pmp_test_smc_read_cb)
		return pmp_test_smc_read_cb(smc, key, buf, size);
	return apple_smc_read(smc, key, buf, size);
}

static u64 pmp_test_gpu_epoch(const struct apple_pmp_sensor_data *data)
{
	return pmp_test_gpu_epoch_val;
}

static void pmp_test_gpu_publish(const struct apple_pmp_sensor_data *data, u64 epoch,
				 unsigned int level, u64 sample_ns)
{
	pmp_test_gpu_pub_level = level;
	pmp_test_gpu_pub_ns = sample_ns;
	pmp_test_gpu_pub_calls++;
}

/* The PMP driver needs Rust, which these tests do not. */
#define apple_pmp_gpu_epoch	pmp_test_gpu_epoch
#define apple_pmp_gpu_publish	pmp_test_gpu_publish
#define apple_smc_get_key_info	pmp_test_smc_get_key_info
#define apple_smc_read		pmp_test_smc_read

/* This copy must never bind to a real PMP. */
#undef module_platform_driver
#define module_platform_driver(drv) \
	static struct platform_driver * const pmp_test_driver __maybe_unused = &(drv)

#include "apple-pmp-thermal.c"

#define PMP_TEST_MIN_KHZ	1000000
#define PMP_TEST_MAX_KHZ	3000000

static struct cpufreq_frequency_table pmp_test_table[] = {
	{ .frequency = PMP_TEST_MIN_KHZ },
	{ .frequency = 2000000 },
	{ .frequency = PMP_TEST_MAX_KHZ },
	{ .frequency = CPUFREQ_TABLE_END },
};

struct pmp_test {
	struct apple_pmp_sensor_data sensors;
	long mc;
	struct cpufreq_policy policy[2];
	struct work_struct work;
	struct completion sampled;
	bool cpus_idle;
};

/* The policies are the test's memory: no last reference frees them. */
static const struct kobj_type pmp_test_policy_ktype = {};

static int pmp_test_read(void *cookie, unsigned int channel, long *value)
{
	struct pmp_test *t = cookie;

	*value = t->mc;
	return 0;
}

/* As apple_pmp_poll_work() begins. */
static void pmp_test_sample(struct work_struct *work)
{
	struct pmp_test *t = container_of(work, struct pmp_test, work);

	t->cpus_idle = apple_pmp_cpus_idle(ktime_get_ns());
	apple_pmp_sample(t->cpus_idle);
	complete(&t->sampled);
}

static int pmp_test_init(struct kunit *test)
{
	struct pmp_test *t = kunit_kzalloc(test, sizeof(*t), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, t);
	test->priv = t;
	t->sensors.read = pmp_test_read;
	t->sensors.cookie = t;
	INIT_WORK(&t->work, pmp_test_sample);
	init_completion(&t->sampled);

	/* As apple_pmp_thermal_probe() and apple_pmp_thermal_setup() do. */
	pmp_test_gpu_epoch_val = 0;
	pmp_test_gpu_pub_level = 0;
	pmp_test_gpu_pub_ns = 0;
	pmp_test_gpu_pub_calls = 0;
	pmp_thermal.sensors = &t->sensors;
	pmp_thermal.critical = (struct apple_pmp_confirmation) {};
	pmp_thermal.critical_dumped = false;
	pmp_thermal.gpu_epoch = 0;
	pmp_thermal.gpu_published = false;
	apple_pmp_power_init(&pmp_thermal.power);
	apple_pmp_cooling_init_limits(&pmp_thermal.cooling, apple_pmp_board_limits());
	pmp_thermal.enabled = true;
	return 0;
}

static void pmp_test_exit(struct kunit *test)
{
	if (test->priv)
		apple_pmp_thermal_cleanup();
}

static s32 pmp_test_max(struct cpufreq_policy *policy)
{
	return freq_qos_read_value(&policy->constraints, FREQ_QOS_MAX);
}

/* The driver holds cluster @i, which is cool: its guard limits nothing. */
static struct cpufreq_policy *pmp_test_cluster(struct kunit *test, unsigned int i)
{
	struct apple_pmp_cluster *c = &pmp_thermal.clusters[i];
	struct pmp_test *t = test->priv;
	struct cpufreq_policy *policy = &t->policy[i];
	int ret;

	policy->cpu = cpumask_first(cpu_online_mask);
	policy->freq_table = pmp_test_table;
	policy->freq_table_sorted = CPUFREQ_TABLE_SORTED_ASCENDING;
	policy->cpuinfo.min_freq = PMP_TEST_MIN_KHZ;
	policy->cpuinfo.max_freq = PMP_TEST_MAX_KHZ;
	init_rwsem(&policy->rwsem);
	freq_constraints_init(&policy->constraints);
	kobject_init(&policy->kobj, &pmp_test_policy_ktype);

	/* apple_pmp_discover_clusters() returns a policy with a reference. */
	kobject_get(&policy->kobj);
	c->policy = policy;
	cpus_read_lock();
	ret = apple_pmp_add_cluster(i);
	cpus_read_unlock();
	KUNIT_ASSERT_EQ(test, ret, 0);
	KUNIT_EXPECT_EQ(test, pmp_test_max(policy), PMP_TEST_MIN_KHZ);

	ret = freq_qos_update_request(&c->guard, FREQ_QOS_MAX_DEFAULT_VALUE);
	KUNIT_ASSERT_GE(test, ret, 0);
	KUNIT_EXPECT_EQ(test, pmp_test_max(policy), PMP_TEST_MAX_KHZ);
	return policy;
}

/* A cluster fails to come online: cpufreq frees its policy, the other one stays. */
static void pmp_test_policy_removed(struct kunit *test)
{
	struct cpufreq_policy *kept = pmp_test_cluster(test, 0);
	struct cpufreq_policy *gone = pmp_test_cluster(test, 1);
	struct pmp_test *t = test->priv;
	unsigned int i;
	int ret;

	cpus_read_lock();
	ret = apple_pmp_policy_notify(&apple_pmp_policy_nb, CPUFREQ_REMOVE_POLICY, gone);
	cpus_read_unlock();
	KUNIT_EXPECT_EQ(test, ret, NOTIFY_OK);

	/* cpufreq_policy_free() waits until its own reference is the last one. */
	KUNIT_EXPECT_EQ(test, kref_read(&gone->kobj.kref), 1);
	/* The requests of the guard and of the cooling device are gone too. */
	KUNIT_EXPECT_TRUE(test, plist_head_empty(&gone->constraints.max_freq.list));

	/* The other cluster is still held back, and a critical die is still seen. */
	t->mc = APPLE_PMP_CRITICAL_MC;
	for (i = 0; i < 3; i++) {
		KUNIT_EXPECT_EQ(test, apple_pmp_sample(false), 0);
		fsleep(6000);
	}
	KUNIT_EXPECT_TRUE(test, pmp_thermal.critical.confirmed);
	KUNIT_EXPECT_EQ(test, kref_read(&kept->kobj.kref), 2);
	KUNIT_EXPECT_EQ(test, pmp_test_max(kept), PMP_TEST_MIN_KHZ);
}

/* A CPU that cpufreq did not take must not come online. */
static void pmp_test_cpu_without_policy(struct kunit *test)
{
	unsigned int cpu = cpumask_first(cpu_online_mask);

	if (cpufreq_cpu_policy(cpu))
		kunit_skip(test, "a cpufreq driver has this CPU");
	KUNIT_EXPECT_EQ(test, apple_pmp_cpu_online(cpu), -ENODEV);
}

/* Critical temperatures count while CPU hotplug does not finish. */
static void pmp_test_hotplug_busy(struct kunit *test)
{
	struct pmp_test *t = test->priv;
	unsigned long left;

	t->mc = APPLE_PMP_CRITICAL_MC;
	pmp_thermal.idle.cpus_idle = true;
	cpus_write_lock();
	queue_work(system_dfl_wq, &t->work);
	left = wait_for_completion_timeout(&t->sampled, 10 * HZ);
	cpus_write_unlock();
	/* A sample that waited for the lock ends now. */
	flush_work(&t->work);

	KUNIT_EXPECT_NE(test, left, 0UL);
	KUNIT_EXPECT_EQ(test, pmp_thermal.critical.count, 1U);
	/* The CPUs count as busy, whatever the last answer was. */
	KUNIT_EXPECT_FALSE(test, t->cpus_idle);
}

static int pmp_test_frame_read(void *cookie, unsigned int channel, long *value)
{
	const struct apple_pmp_snapshot *frame = cookie;

	*value = frame->values[channel];
	return frame->errors[channel];
}

/* Drive the actual cache and observer on the suite's unbound driver copy. */
static void pmp_test_zero_status(struct kunit *test)
{
	struct pmp_test *t = test->priv;
	struct apple_pmp_snapshot *frame;
	u64 direct = pmp_zero.direct, held = pmp_zero.held;
	unsigned int i;
	u64 source;
	char *buf;

	frame = kunit_kzalloc(test, sizeof(*frame), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, frame);
	buf = kunit_kzalloc(test, PAGE_SIZE, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	t->sensors.read = pmp_test_frame_read;
	t->sensors.cookie = frame;
	for (i = 0; i < PMP_TEMP_CHANNELS; i++)
		frame->errors[i] = -ENODATA;

	/* The absent slots are zero-initialized but must never be counted. */
	frame->errors[1] = 0;
	frame->values[1] = -16;
	frame->errors[5] = 0;
	KUNIT_ASSERT_EQ(test, apple_pmp_sample(false), 0);
	KUNIT_EXPECT_EQ(test, pmp_thermal.cached_mc, 0L);
	KUNIT_EXPECT_EQ(test, pmp_zero.direct, direct + 1);
	KUNIT_EXPECT_FALSE(test, pmp_zero.last_held);
	KUNIT_EXPECT_EQ(test, pmp_zero.valid_mask, 0x22U);
	KUNIT_EXPECT_EQ(test, pmp_zero.zero_mask, 0x20U);
	source = pmp_thermal.hold.real_valid_ns;
	KUNIT_EXPECT_EQ(test, pmp_zero.source_ns, source);

	frame->errors[1] = -ENODATA;
	frame->errors[5] = -ENODATA;
	KUNIT_ASSERT_EQ(test, apple_pmp_sample(true), 0);
	KUNIT_EXPECT_EQ(test, pmp_thermal.cached_mc, 0L);
	KUNIT_EXPECT_TRUE(test, pmp_zero.last_held);
	KUNIT_EXPECT_EQ(test, pmp_zero.source_ns, source);
	KUNIT_EXPECT_FALSE(test, pmp_zero.source_cpus_idle);
	KUNIT_EXPECT_GT(test, apple_pmp_zero_status(buf, NULL), 0);
	KUNIT_EXPECT_NOT_NULL(test, strstr(buf, "valid_mask=0x22 zero_mask=0x20 "));
	KUNIT_EXPECT_NOT_NULL(test, strstr(buf, "last_held=1 last_qos_error=0"));

	/* No event for a positive hotspot, failed sample or cleared history. */
	frame->errors[1] = 0;
	frame->values[1] = 65000;
	frame->errors[5] = 0;
	KUNIT_ASSERT_EQ(test, apple_pmp_sample(false), 0);
	KUNIT_EXPECT_EQ(test, pmp_thermal.cached_mc, 65000L);
	frame->errors[1] = -EIO;
	KUNIT_EXPECT_EQ(test, apple_pmp_sample(false), -EIO);
	frame->errors[1] = -ENODATA;
	frame->errors[5] = -ENODATA;
	KUNIT_EXPECT_EQ(test, apple_pmp_sample(true), -ENODATA);
	KUNIT_EXPECT_EQ(test, pmp_zero.direct, direct + 1);
	KUNIT_EXPECT_EQ(test, pmp_zero.held, held + 1);
}

/* Fanless boards must throttle well below the fan-cooled 106-115 C envelope. */
static void pmp_test_fanless_lower_limits(struct kunit *test)
{
	struct cpufreq_policy *p_cluster = pmp_test_cluster(test, 0);
	struct cpufreq_policy *e_cluster = pmp_test_cluster(test, 1);
	struct pmp_test *t = test->priv;
	u64 now = ktime_get_ns();

	KUNIT_ASSERT_FALSE(test, pmp_thermal.power.unbudgeted);

	/* Keep power telemetry fresh and exit startup recovery cleanly. */
	pmp_thermal.power.last_ns = now;
	pmp_thermal.power.level[0] = 0;
	pmp_thermal.power.level[1] = 0;
	pmp_thermal.power.fault = false;
	pmp_thermal.cooling.hard = false;
	pmp_thermal.cooling.level = 0;
	t->mc = 50000;
	KUNIT_EXPECT_EQ(test, apple_pmp_sample(false), 0);
	KUNIT_EXPECT_EQ(test, pmp_thermal.guard_level, 0U);
	KUNIT_EXPECT_EQ(test, pmp_test_max(p_cluster), PMP_TEST_MAX_KHZ);
	KUNIT_EXPECT_EQ(test, pmp_test_max(e_cluster), PMP_TEST_MAX_KHZ);

	/* At 100 C a fanless board must already engage die backstop cooling. */
	pmp_thermal.power.last_ns = ktime_get_ns();
	t->mc = 100000;
	KUNIT_EXPECT_EQ(test, apple_pmp_sample(false), 0);
	KUNIT_EXPECT_GT(test, pmp_thermal.guard_level, 0U);
	KUNIT_EXPECT_LT(test, pmp_test_max(p_cluster), PMP_TEST_MAX_KHZ);

	/* At 105 C a fanless board must reach full protection (min freq). */
	pmp_thermal.power.last_ns = ktime_get_ns();
	t->mc = 105000;
	KUNIT_EXPECT_EQ(test, apple_pmp_sample(false), 0);
	KUNIT_EXPECT_EQ(test, pmp_thermal.guard_level, 8U);
	KUNIT_EXPECT_EQ(test, pmp_test_max(p_cluster), PMP_TEST_MIN_KHZ);
	KUNIT_EXPECT_EQ(test, pmp_test_max(e_cluster), PMP_TEST_MIN_KHZ);
}

/* SMC thermal-pressure sleep demand must cut CPU and GPU power immediately,
 * even when die temperature is below the passive trip (e.g. 94 C).
 */
static void pmp_test_smc_thermal_sleep_cuts_power(struct kunit *test)
{
	struct cpufreq_policy *p_cluster = pmp_test_cluster(test, 0);
	struct cpufreq_policy *e_cluster = pmp_test_cluster(test, 1);
	struct pmp_test *t = test->priv;
	u64 now = ktime_get_ns();
	int ret;

	pmp_test_gpu_epoch_val = 7;
	pmp_thermal.gpu_epoch = 7;
	pmp_thermal.power.active = 7;
	pmp_thermal.power.last_ns = now;
	pmp_thermal.power.level[0] = 0;
	pmp_thermal.power.level[1] = 0;
	pmp_thermal.power.level[2] = 0;
	pmp_thermal.power.credit_mj = APPLE_PMP_BURST_MJ;
	pmp_thermal.power.sustainable_mw = 12000;
	pmp_thermal.power.fault = false;
	pmp_thermal.cooling.hard = false;
	pmp_thermal.cooling.level = 0;
	t->mc = 94000;
	KUNIT_EXPECT_EQ(test, apple_pmp_sample(false), 0);
	KUNIT_EXPECT_EQ(test, pmp_test_max(p_cluster), PMP_TEST_MAX_KHZ);
	KUNIT_EXPECT_EQ(test, pmp_test_max(e_cluster), PMP_TEST_MAX_KHZ);

	/* Fire SMC thermal-pressure sleep notifier. */
	ret = apple_pmp_smc_thermal_notify(&apple_pmp_smc_thermal_nb,
					   APPLE_SMC_THERMAL_SLEEP_DEMAND, NULL);
	KUNIT_EXPECT_EQ(test, ret, NOTIFY_OK);
	KUNIT_EXPECT_EQ(test, pmp_thermal.power.level[0], 8U);
	KUNIT_EXPECT_EQ(test, pmp_thermal.power.level[1], 8U);
	KUNIT_EXPECT_EQ(test, pmp_thermal.power.level[2], 8U);
	KUNIT_EXPECT_EQ(test, pmp_thermal.power.credit_mj, 0LL);
	KUNIT_EXPECT_EQ(test, pmp_thermal.power.sustainable_mw, APPLE_PMP_SUSTAINABLE_MIN_MW);
	KUNIT_EXPECT_EQ(test, pmp_thermal.power.smc_pressure_events, 1U);
	KUNIT_EXPECT_EQ(test, pmp_test_max(p_cluster), PMP_TEST_MIN_KHZ);
	KUNIT_EXPECT_EQ(test, pmp_test_max(e_cluster), PMP_TEST_MIN_KHZ);
	KUNIT_EXPECT_GT(test, pmp_test_gpu_pub_calls, 0U);
	KUNIT_EXPECT_EQ(test, pmp_test_gpu_pub_level, 8U);
	KUNIT_EXPECT_NE(test, pmp_test_gpu_pub_ns, 0ULL);
}

/* Trapping mTPL=3 must tighten CPU QoS ceilings and appear in power_status. */
static void pmp_test_mtpl_trapping_and_status(struct kunit *test)
{
	struct cpufreq_policy *p_cluster = pmp_test_cluster(test, 0);
	struct cpufreq_policy *e_cluster = pmp_test_cluster(test, 1);
	const u32 light[3] = { 1000, 500, 500 };
	char *buf;
	u64 now = ktime_get_ns();

	buf = kunit_kzalloc(test, PAGE_SIZE, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, buf);

	KUNIT_EXPECT_GT(test, apple_pmp_power_status(buf, NULL), 0);
	KUNIT_EXPECT_NOT_NULL(test, strstr(buf, "mtpl=-1"));

	pmp_thermal.cooling.hard = false;
	pmp_thermal.cooling.level = 0;
	pmp_thermal.guard_level = 0;
	pmp_thermal.power.initialized = true;
	pmp_thermal.power.good = 2;
	pmp_thermal.power.fault = false;
	pmp_thermal.power.filtered_mc = 70000;
	pmp_thermal.power.tune_ns = now;
	pmp_thermal.power.last_ns = now;
	memset(pmp_thermal.power.level, 0, sizeof(pmp_thermal.power.level));
	KUNIT_EXPECT_EQ(test, apple_pmp_guard(0), 0);
	KUNIT_EXPECT_EQ(test, pmp_test_max(p_cluster), PMP_TEST_MAX_KHZ);
	KUNIT_EXPECT_EQ(test, pmp_test_max(e_cluster), PMP_TEST_MAX_KHZ);

	pmp_thermal.power.last_ns = 0;
	apple_pmp_power_sample_pressure(&pmp_thermal.power, now, light, 70000,
					APPLE_PMP_PRESSURE_TRAPPING, 0);
	KUNIT_EXPECT_EQ(test, pmp_thermal.power.level[0],
			(unsigned int)APPLE_PMP_PRESSURE_TRAP_LEVEL);
	KUNIT_EXPECT_EQ(test, pmp_thermal.power.level[1],
			(unsigned int)APPLE_PMP_PRESSURE_TRAP_LEVEL);
	KUNIT_EXPECT_EQ(test, apple_pmp_guard(0), 0);
	KUNIT_EXPECT_LT(test, pmp_test_max(p_cluster), PMP_TEST_MAX_KHZ);
	KUNIT_EXPECT_LT(test, pmp_test_max(e_cluster), PMP_TEST_MAX_KHZ);
	KUNIT_EXPECT_GT(test, pmp_test_max(p_cluster), PMP_TEST_MIN_KHZ);
	KUNIT_EXPECT_GT(test, apple_pmp_power_status(buf, NULL), 0);
	KUNIT_EXPECT_NOT_NULL(test, strstr(buf, "mtpl=3"));
}

static int pmp_test_mtpl_info_ret;
static struct apple_smc_key_info pmp_test_mtpl_info;
static unsigned int pmp_test_mtpl_info_calls;
static int pmp_test_mtpl_read_ret;
static s32 pmp_test_mtpl_read_val;
static unsigned int pmp_test_mtpl_read_calls;

static int pmp_test_mtpl_info_fn(struct apple_smc *smc, smc_key key,
				 struct apple_smc_key_info *info)
{
	pmp_test_mtpl_info_calls++;
	if (pmp_test_mtpl_info_ret >= 0 && info)
		*info = pmp_test_mtpl_info;
	return pmp_test_mtpl_info_ret;
}

static int pmp_test_mtpl_read_fn(struct apple_smc *smc, smc_key key,
				 void *buf, size_t size)
{
	__le32 raw = cpu_to_le32((u32)pmp_test_mtpl_read_val);

	pmp_test_mtpl_read_calls++;
	if (pmp_test_mtpl_read_ret < 0)
		return pmp_test_mtpl_read_ret;
	if (size >= sizeof(raw))
		memcpy(buf, &raw, sizeof(raw));
	return pmp_test_mtpl_read_ret;
}

/*
 * Transient/ambiguous SMC metadata errors (-EIO, -EINVAL) must remain
 * retryable without changing bind_gen, and transient sample read failures
 * must not invalidate metadata. Only -ENOENT or metadata mismatch caches
 * UNSUPPORTED.
 */
static void pmp_test_mtpl_metadata_retry(struct kunit *test)
{
	struct apple_smc smc = {
		.bind_gen = 1,
		.boot_stage = APPLE_SMC_INITIALIZED,
	};
	int pressure;

	pmp_test_smc_info_cb = pmp_test_mtpl_info_fn;
	pmp_test_smc_read_cb = pmp_test_mtpl_read_fn;
	pmp_test_mtpl_info_calls = 0;
	pmp_test_mtpl_read_calls = 0;
	pmp_test_mtpl_info = (struct apple_smc_key_info){
		.size = sizeof(s32),
		.type_code = __SMC_KEY('s', 'i', '3', '2'),
		.flags = APPLE_SMC_READABLE,
	};

	/* -EIO -> success without changing bind_gen. */
	pmp_thermal.pressure_key = SMC_KEY(mTPL);
	apple_pmp_pressure_reset();
	pmp_test_mtpl_info_ret = -EIO;
	pressure = APPLE_PMP_PRESSURE_NONE;
	apple_pmp_power_read_pressure(&smc, &pressure);
	KUNIT_EXPECT_EQ(test, pmp_thermal.pressure_state,
			APPLE_PMP_PRESSURE_UNVALIDATED);
	KUNIT_EXPECT_EQ(test, pressure, APPLE_PMP_PRESSURE_NONE);

	pmp_test_mtpl_info_ret = 0;
	pmp_test_mtpl_read_ret = sizeof(s32);
	pmp_test_mtpl_read_val = APPLE_PMP_PRESSURE_HEAVY;
	pressure = APPLE_PMP_PRESSURE_NONE;
	apple_pmp_power_read_pressure(&smc, &pressure);
	KUNIT_EXPECT_EQ(test, pmp_thermal.pressure_state,
			APPLE_PMP_PRESSURE_PRESENT);
	KUNIT_EXPECT_EQ(test, pressure, APPLE_PMP_PRESSURE_HEAVY);

	/* Transient sample read error preserves PRESENT and retries next poll. */
	pmp_test_mtpl_read_ret = -ETIMEDOUT;
	pressure = APPLE_PMP_PRESSURE_NONE;
	apple_pmp_power_read_pressure(&smc, &pressure);
	KUNIT_EXPECT_EQ(test, pmp_thermal.pressure_state,
			APPLE_PMP_PRESSURE_PRESENT);
	KUNIT_EXPECT_EQ(test, pressure, APPLE_PMP_PRESSURE_NONE);

	pmp_test_mtpl_read_ret = sizeof(s32);
	pmp_test_mtpl_read_val = APPLE_PMP_PRESSURE_TRAPPING;
	pressure = APPLE_PMP_PRESSURE_NONE;
	apple_pmp_power_read_pressure(&smc, &pressure);
	KUNIT_EXPECT_EQ(test, pressure, APPLE_PMP_PRESSURE_TRAPPING);

	/* -EINVAL -> success without changing bind_gen. */
	apple_pmp_pressure_reset();
	pmp_test_mtpl_info_ret = -EINVAL;
	pressure = APPLE_PMP_PRESSURE_NONE;
	apple_pmp_power_read_pressure(&smc, &pressure);
	KUNIT_EXPECT_EQ(test, pmp_thermal.pressure_state,
			APPLE_PMP_PRESSURE_UNVALIDATED);

	pmp_test_mtpl_info_ret = 0;
	pmp_test_mtpl_read_ret = sizeof(s32);
	pmp_test_mtpl_read_val = APPLE_PMP_PRESSURE_MODERATE;
	pressure = APPLE_PMP_PRESSURE_NONE;
	apple_pmp_power_read_pressure(&smc, &pressure);
	KUNIT_EXPECT_EQ(test, pmp_thermal.pressure_state,
			APPLE_PMP_PRESSURE_PRESENT);
	KUNIT_EXPECT_EQ(test, pressure, APPLE_PMP_PRESSURE_MODERATE);

	/* Definitive -ENOENT caches UNSUPPORTED and stops querying. */
	apple_pmp_pressure_reset();
	pmp_test_mtpl_info_calls = 0;
	pmp_test_mtpl_info_ret = -ENOENT;
	pressure = APPLE_PMP_PRESSURE_NONE;
	apple_pmp_power_read_pressure(&smc, &pressure);
	KUNIT_EXPECT_EQ(test, pmp_thermal.pressure_state,
			APPLE_PMP_PRESSURE_UNSUPPORTED);
	apple_pmp_power_read_pressure(&smc, &pressure);
	KUNIT_EXPECT_EQ(test, pmp_test_mtpl_info_calls, 1U);

	/* Metadata type mismatch caches UNSUPPORTED. */
	apple_pmp_pressure_reset();
	pmp_test_mtpl_info_ret = 0;
	pmp_test_mtpl_info.type_code = __SMC_KEY('u', 'i', '3', '2');
	pressure = APPLE_PMP_PRESSURE_NONE;
	apple_pmp_power_read_pressure(&smc, &pressure);
	KUNIT_EXPECT_EQ(test, pmp_thermal.pressure_state,
			APPLE_PMP_PRESSURE_UNSUPPORTED);

	pmp_test_smc_info_cb = NULL;
	pmp_test_smc_read_cb = NULL;
}

static struct kunit_case pmp_test_cases[] = {
	KUNIT_CASE(pmp_test_zero_status),
	KUNIT_CASE(pmp_test_policy_removed),
	KUNIT_CASE(pmp_test_cpu_without_policy),
	KUNIT_CASE(pmp_test_hotplug_busy),
	KUNIT_CASE(pmp_test_fanless_lower_limits),
	KUNIT_CASE(pmp_test_smc_thermal_sleep_cuts_power),
	KUNIT_CASE(pmp_test_mtpl_trapping_and_status),
	KUNIT_CASE(pmp_test_mtpl_metadata_retry),
	{}
};

static struct kunit_suite pmp_test_suite = {
	.name = "apple-pmp-thermal",
	.init = pmp_test_init,
	.exit = pmp_test_exit,
	.test_cases = pmp_test_cases,
};

kunit_test_suite(pmp_test_suite);

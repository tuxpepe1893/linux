/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_SOC_APPLE_PMP_POWER_POLICY_H
#define _LINUX_SOC_APPLE_PMP_POWER_POLICY_H

/* Provisional J713 measured-rail feedback, not Apple's power model/TDP.
 * Domains are PP0b (P CPU), PPbb (E CPU), PP1b (GPU). Their sum excludes
 * other SoC/system rails; independent die protection remains mandatory.
 * Slow temperature feedback adapts sustainable watts. A bounded energy bucket
 * permits bursts; neither a cool die spike nor missing telemetry refills it.
 * Units: mW, mJ, mC, monotonic ns. No floating point or per-OPP watt guesses.
 */
#define APPLE_PMP_BURST_MJ 600000LL
#define APPLE_PMP_BURST_MW 20000
#define APPLE_PMP_POWER_STALE_NS 3000000000ULL
#define APPLE_PMP_SUSTAINABLE_MIN_MW 4000
#define APPLE_PMP_SUSTAINABLE_DEFAULT_MW 8000
#define APPLE_PMP_SUSTAINABLE_MAX_MW 16000
/*
 * Gate die-driven sustainable_mw cuts until measured rail draw converges near
 * the active sustained budget, preventing post-burst integrator windup while
 * step-wise throttling is still bringing 14-20 W bursts down to PL1.
 */
#define APPLE_PMP_CONVERGE_MARGIN_MW 1500
/*
 * Step down every 500 ms poll (450 ms guard for timer jitter) when measured
 * rail power exceeds the active budget by more than this margin; moderate
 * corrections and all releases stay at 1000 ms.
 */
#define APPLE_PMP_FAST_STEP_EXCESS_MW 2000
#define APPLE_PMP_STEP_NS 1000000000ULL
#define APPLE_PMP_FAST_STEP_NS 450000000ULL
/*
 * SMC thermal pressure levels (mTPL): 0 nominal, 1 moderate, 2 heavy,
 * 3 trapping, 4 sleeping. Negative values mean pressure telemetry is absent.
 */
#define APPLE_PMP_PRESSURE_NONE -1
#define APPLE_PMP_PRESSURE_NOMINAL 0
#define APPLE_PMP_PRESSURE_MODERATE 1
#define APPLE_PMP_PRESSURE_HEAVY 2
#define APPLE_PMP_PRESSURE_TRAPPING 3
#define APPLE_PMP_PRESSURE_SLEEPING 4
#define APPLE_PMP_PRESSURE_MOD_BURST_MW 12000
#define APPLE_PMP_PRESSURE_HEAVY_MW 6000
#define APPLE_PMP_PRESSURE_TRAP_LEVEL 6
/*
 * Hold all active CPU/GPU domains at full power cut for 30 s after the last
 * SMC thermal-pressure sleep demand so chassis/skin heat can fall before
 * gradual release resumes.
 */
#define APPLE_PMP_SMC_PRESSURE_HOLD_NS 30000000000ULL

struct apple_pmp_power_policy {
	/* zero_ns: the last zero CPU rail read since the last real sample, or 0. */
	unsigned long long last_ns, change_ns, tune_ns, zero_ns;
	unsigned long long smc_pressure_until_ns;
	long long credit_mj;
	int sustainable_mw, allowed_mw, total_mw, filtered_mc;
	int thermal_pressure;
	unsigned int level[3], next_release, good;
	unsigned int active, smc_pressure_events;
	bool initialized, fault, unbudgeted;
};

/* SMC little-endian IEEE binary32 Watts -> mW. Reject NaN/Inf, negative,
 * or >50 W per rail rather than overflowing or interpreting errors as idle.
 */
static inline bool apple_pmp_power_decode(unsigned int bits, unsigned int *mw)
{
	unsigned int exponent = (bits >> 23) & 255;
	unsigned long long value;

	if ((bits >> 31) || exponent > 132)
		return false;
	if (exponent < 100) {
		*mw = 0;
		return true;
	}
	value = ((bits & 0x7fffff) | 0x800000ULL) * 1000;
	value >>= 150 - exponent;
	if (value > 50000)
		return false;
	*mw = value;
	return true;
}

static inline void apple_pmp_power_init(struct apple_pmp_power_policy *s)
{
	*s = (struct apple_pmp_power_policy) {
		.sustainable_mw = APPLE_PMP_SUSTAINABLE_DEFAULT_MW,
		.allowed_mw = APPLE_PMP_SUSTAINABLE_DEFAULT_MW,
		.thermal_pressure = APPLE_PMP_PRESSURE_NONE,
		.level = {8, 8, 8}, .fault = true,
		.active = 7,
	};
}

/* A Mac whose fan the SMC appears to run on the heat the SoC makes: the
 * energy budget above is the fanless Airs' and takes that heat away, so the
 * fan stops and power stays near the floor. Such a board keeps the die guard as its
 * limit; the rails are still read, and a fault or a gap in them still selects
 * full protection and recovers one step per second, as on the Airs.
 */
static inline void apple_pmp_power_init_unbudgeted(struct apple_pmp_power_policy *s)
{
	apple_pmp_power_init(s);
	s->sustainable_mw = 0;
	s->allowed_mw = 0;
	s->unbudgeted = true;
}

/* A newly attached consumer starts restricted. An absent consumer cannot
 * absorb releases or be selected as a way to reduce measured consumption.
 */
static inline void apple_pmp_power_set_active(struct apple_pmp_power_policy *s,
					    unsigned int active)
{
	for (unsigned int i = 0; i < 3; i++) {
		if (!(active & (1U << i)))
			s->level[i] = 0;
		else if (!(s->active & (1U << i)))
			s->level[i] = 8;
	}
	s->active = active & 7;
}

static inline void apple_pmp_power_fail(struct apple_pmp_power_policy *s)
{
	for (unsigned int i = 0; i < 3; i++)
		s->level[i] = s->active & (1U << i) ? 8 : 0;
	s->thermal_pressure = APPLE_PMP_PRESSURE_NONE;
	s->fault = true;
	s->good = 0;
}

/*
 * SMC firmware signalled thermal-pressure sleep: slash every active CPU/GPU
 * domain to minimum power immediately, drain burst credit, drop the sustained
 * budget to its floor, and hold until APPLE_PMP_SMC_PRESSURE_HOLD_NS elapses
 * after the latest SMC demand.
 */
static inline void apple_pmp_power_smc_pressure_clamp(struct apple_pmp_power_policy *s,
						      unsigned long long now)
{
	for (unsigned int i = 0; i < 3; i++)
		s->level[i] = s->active & (1U << i) ? 8 : 0;
	s->credit_mj = 0;
	if (!s->unbudgeted) {
		s->sustainable_mw = APPLE_PMP_SUSTAINABLE_MIN_MW;
		s->allowed_mw = APPLE_PMP_SUSTAINABLE_MIN_MW;
	}
	s->smc_pressure_until_ns = now + APPLE_PMP_SMC_PRESSURE_HOLD_NS;
	s->change_ns = now;
}

static inline void apple_pmp_power_smc_pressure(struct apple_pmp_power_policy *s,
						unsigned long long now)
{
	apple_pmp_power_smc_pressure_clamp(s, now);
	s->smc_pressure_events++;
}

static inline bool apple_pmp_power_smc_pressure_active(const struct apple_pmp_power_policy *s,
						       unsigned long long now)
{
	return s->smc_pressure_until_ns && now < s->smc_pressure_until_ns;
}

/* Shift policy timestamps forward by the paused span across system sleep or an
 * aborted suspend so paused time neither counts as a telemetry gap nor refills
 * the energy bucket, while preserving the pre-suspend sample age and any
 * already-expired budget.
 */
static inline void apple_pmp_power_resume(struct apple_pmp_power_policy *s,
					  unsigned long long pause_ns,
					  unsigned long long now)
{
	unsigned long long paused;

	if (!pause_ns || now <= pause_ns)
		return;
	paused = now - pause_ns;
	if (s->last_ns && s->last_ns <= pause_ns)
		s->last_ns += paused;
	if (s->zero_ns && s->zero_ns <= pause_ns)
		s->zero_ns += paused;
	if (s->change_ns && s->change_ns <= pause_ns)
		s->change_ns += paused;
	if (s->tune_ns && s->tune_ns <= pause_ns)
		s->tune_ns += paused;
	if (s->smc_pressure_until_ns && s->smc_pressure_until_ns > pause_ns)
		s->smc_pressure_until_ns += paused;
}

/* Release the largest weighted restriction above min_level, round-robin on ties. */
static inline void apple_pmp_power_release_min(struct apple_pmp_power_policy *s,
					       unsigned long long now,
					       const unsigned int weight[3],
					       unsigned int min_level)
{
	unsigned int i, chosen = 3;

	for (i = 0; i < 3; i++) {
		unsigned int candidate = (s->next_release + i) % 3;

		if ((s->active & (1U << candidate)) &&
		    s->level[candidate] > min_level &&
		    (chosen == 3 ||
		    s->level[candidate] * weight[candidate] >
		    s->level[chosen] * weight[chosen]))
			chosen = candidate;
	}
	if (chosen < 3) {
		s->level[chosen]--;
		s->next_release = (chosen + 1) % 3;
	}
	s->change_ns = now;
}

/* Release the largest weighted restriction, round-robin on ties. */
static inline void apple_pmp_power_release(struct apple_pmp_power_policy *s,
					   unsigned long long now,
					   const unsigned int weight[3])
{
	apple_pmp_power_release_min(s, now, weight, 0);
}

/* Time since the SMC last answered a rail read. A zero CPU rail read is an
 * answer: apple_pmp_power_missing() bounds a run of them itself, so a real
 * sample after a held run is no telemetry gap.
 */
static inline unsigned long long apple_pmp_power_since(const struct apple_pmp_power_policy *s,
						       unsigned long long now)
{
	unsigned long long seen = s->zero_ns > s->last_ns ? s->zero_ns : s->last_ns;

	return seen ? now - seen : 0;
}

/* On an unbudgeted board die temperature does not drive an energy bucket.
 * While every die sensor is dark (-ENODATA) and the SMC rails were read, keep
 * the rail sum and sample timestamp current so a >2 s idle dark span does not
 * trip the gap fault on the next valid die reading. A genuine >2 s telemetry
 * gap still fails closed, and any prior fault stays latched until valid die
 * samples confirm recovery.
 */
static inline void apple_pmp_power_dark(struct apple_pmp_power_policy *s,
					unsigned long long now,
					const unsigned int mw[3])
{
	unsigned long long dt = s->last_ns ? now - s->last_ns : 0;
	unsigned int i;

	if (!s->unbudgeted)
		return;
	if (apple_pmp_power_since(s, now) > 2000000000ULL) {
		apple_pmp_power_fail(s);
		s->last_ns = now;
		s->zero_ns = 0;
		return;
	}
	s->zero_ns = 0;
	if (s->last_ns && dt < 400000000ULL)
		return;
	s->last_ns = now;
	s->total_mw = 0;
	for (i = 0; i < 3; i++)
		if (s->active & (1U << i))
			s->total_mw += mw[i];
}

/* A rail read that the SMC answered with zero on both CPU rails carries no
 * sample. An unbudgeted board takes no limit from the rails, so it holds the
 * levels while the zero read comes at most 2 s after the last real sample, and
 * fails closed on every zero read after that. The time of the last real sample
 * never moves: the CPU guard and the GPU still expire the levels
 * APPLE_PMP_POWER_STALE_NS after it, and only a real sample starts recovery.
 * A budgeted board fails closed at once, as before, so missing telemetry never
 * refills its energy bucket. Returns true if held.
 */
static inline bool apple_pmp_power_missing(struct apple_pmp_power_policy *s,
					   unsigned long long now)
{
	if (!s->unbudgeted) {
		apple_pmp_power_fail(s);
		s->last_ns = now;
		return false;
	}
	s->zero_ns = now;
	if (s->last_ns && now - s->last_ns <= 2000000000ULL)
		return true;
	apple_pmp_power_fail(s);
	return false;
}

static inline void
apple_pmp_power_sample_pressure(struct apple_pmp_power_policy *s,
				unsigned long long now,
				const unsigned int mw[3], int mc,
				int pressure, int error)
{
	unsigned long long dt = s->last_ns ? now - s->last_ns : 0;
	unsigned long long ms = dt / 1000000ULL;
	/* Prefer graphics responsiveness when all domains contend, without
	 * starving P-cores under heavy CPU+GPU load. These are policy weights,
	 * not watt estimates/reservations: idle GPU capacity remains available
	 * to CPUs. Equal P/E weights, 2x GPU weight, round-robin ties.
	 */
	static const unsigned int weight[3] = {1, 1, 2};
	unsigned int i, chosen = 3, min_level = 0;
	int target_mc = 85000;
	int sust_max_mw = APPLE_PMP_SUSTAINABLE_MAX_MW;
	int burst_mw = APPLE_PMP_BURST_MW;
	int prev_pressure;
	long long burst_headroom;
	bool gap = apple_pmp_power_since(s, now) > 2000000000ULL;

	if (pressure < 0)
		pressure = APPLE_PMP_PRESSURE_NONE;
	if (error || gap) {
		apple_pmp_power_fail(s);
		s->last_ns = now;
		s->zero_ns = 0;
		return;
	}
	s->zero_ns = 0;
	/* Repeated reads do not advance the control clock or confirmation. */
	if (s->last_ns && dt < 400000000ULL)
		return;
	s->last_ns = now;
	s->total_mw = 0;
	for (i = 0; i < 3; i++)
		if (s->active & (1U << i))
			s->total_mw += mw[i];
	if (!s->initialized) {
		s->initialized = true;
		s->credit_mj = mc < 75000 && !s->unbudgeted &&
			       pressure < APPLE_PMP_PRESSURE_MODERATE ?
			       APPLE_PMP_BURST_MJ : 0;
		s->filtered_mc = mc;
		s->tune_ns = now;
	}
	if (++s->good > 3)
		s->good = 3;
	if (s->good < 3)
		return;
	s->fault = false;
	s->filtered_mc += (mc - s->filtered_mc) * (long long)ms / (long long)(5000 + ms);
	prev_pressure = s->thermal_pressure;
	s->thermal_pressure = pressure;
	/*
	 * SMC sleeping thermal pressure (mTPL >= 4) forces immediate minimum
	 * power on both fanless and fan-cooled boards, matching the RTKit
	 * thermal-sleep notifier without double-counting repeated ticks.
	 */
	if (pressure >= APPLE_PMP_PRESSURE_SLEEPING) {
		if (prev_pressure < APPLE_PMP_PRESSURE_SLEEPING &&
		    !apple_pmp_power_smc_pressure_active(s, now))
			apple_pmp_power_smc_pressure(s, now);
		else
			apple_pmp_power_smc_pressure_clamp(s, now);
		return;
	}
	if (apple_pmp_power_smc_pressure_active(s, now)) {
		for (i = 0; i < 3; i++)
			s->level[i] = s->active & (1U << i) ? 8 : 0;
		s->credit_mj = 0;
		if (!s->unbudgeted) {
			s->sustainable_mw = APPLE_PMP_SUSTAINABLE_MIN_MW;
			s->allowed_mw = APPLE_PMP_SUSTAINABLE_MIN_MW;
		}
		s->change_ns = now;
		return;
	}
	s->smc_pressure_until_ns = 0;
	if (s->unbudgeted) {
		/* Release one step per second; nothing restricts again. */
		if (now >= s->change_ns && now - s->change_ns >= APPLE_PMP_STEP_NS)
			apple_pmp_power_release(s, now, weight);
		return;
	}
	/*
	 * Shape the fanless power envelope using live SMC chassis pressure
	 * (mTPL): nominal pressure permits a 90 C die target; moderate stops
	 * credit refill and trims burst/sustained headroom; heavy drains burst
	 * credit and ramps power toward the floor; trapping enforces a floor
	 * restriction immediately to shed heat before sleeping pressure.
	 */
	if (pressure == APPLE_PMP_PRESSURE_NOMINAL) {
		target_mc = 90000;
	} else if (pressure == APPLE_PMP_PRESSURE_MODERATE) {
		target_mc = 85000;
		sust_max_mw = APPLE_PMP_SUSTAINABLE_DEFAULT_MW;
		burst_mw = APPLE_PMP_PRESSURE_MOD_BURST_MW;
	} else if (pressure == APPLE_PMP_PRESSURE_HEAVY) {
		target_mc = 80000;
		sust_max_mw = APPLE_PMP_PRESSURE_HEAVY_MW;
		burst_mw = APPLE_PMP_PRESSURE_HEAVY_MW;
	} else if (pressure >= APPLE_PMP_PRESSURE_TRAPPING) {
		target_mc = 75000;
		sust_max_mw = APPLE_PMP_SUSTAINABLE_MIN_MW;
		burst_mw = APPLE_PMP_SUSTAINABLE_MIN_MW;
		min_level = APPLE_PMP_PRESSURE_TRAP_LEVEL;
	}
	if (s->sustainable_mw > sust_max_mw)
		s->sustainable_mw = sust_max_mw;
	if (pressure >= APPLE_PMP_PRESSURE_HEAVY)
		s->credit_mj = 0;
	else if (s->total_mw > s->sustainable_mw)
		s->credit_mj -= (s->total_mw - s->sustainable_mw) * (long long)ms / 1000;
	else if (mc < 75000 && pressure < APPLE_PMP_PRESSURE_MODERATE)
		s->credit_mj += (s->sustainable_mw - s->total_mw) * (long long)ms / 1000;
	if (s->credit_mj < 0)
		s->credit_mj = 0;
	if (s->credit_mj > APPLE_PMP_BURST_MJ)
		s->credit_mj = APPLE_PMP_BURST_MJ;
	/* Do not infer sustainable watts from a permitted short hot burst or
	 * while step-wise throttling is still bringing burst power down to PL1.
	 * Once burst energy is spent and rail draw converges near the current
	 * sustained budget, regulate toward target_mc with a 3 C deadband.
	 * Cool idle or light load recovers a depressed budget toward baseline
	 * only when SMC pressure is nominal or unavailable.
	 */
	if (now >= s->tune_ns && now - s->tune_ns >= 2000000000ULL) {
		s->tune_ns = now;
		if (pressure >= APPLE_PMP_PRESSURE_HEAVY) {
			s->sustainable_mw -= 250;
		} else if (!s->credit_mj && s->filtered_mc > target_mc + 3000 &&
			   s->total_mw <= s->sustainable_mw +
			   APPLE_PMP_CONVERGE_MARGIN_MW) {
			s->sustainable_mw -= (s->filtered_mc - target_mc) / 20;
		} else if (pressure < APPLE_PMP_PRESSURE_MODERATE &&
			   s->filtered_mc < 75000 &&
			   s->sustainable_mw < APPLE_PMP_SUSTAINABLE_DEFAULT_MW) {
			s->sustainable_mw += 250;
			if (s->sustainable_mw > APPLE_PMP_SUSTAINABLE_DEFAULT_MW)
				s->sustainable_mw = APPLE_PMP_SUSTAINABLE_DEFAULT_MW;
		} else if (pressure < APPLE_PMP_PRESSURE_MODERATE &&
			   !s->credit_mj && s->filtered_mc < target_mc - 3000 &&
			   (s->level[0] || s->level[1] || s->level[2])) {
			s->sustainable_mw += 125;
		}
		if (s->sustainable_mw < APPLE_PMP_SUSTAINABLE_MIN_MW)
			s->sustainable_mw = APPLE_PMP_SUSTAINABLE_MIN_MW;
		if (s->sustainable_mw > sust_max_mw)
			s->sustainable_mw = sust_max_mw;
	}
	/* Spend at most the remaining energy in the next one-second window.
	 * This tapers the final burst instead of overspending a tiny last credit.
	 */
	burst_headroom = burst_mw > s->sustainable_mw ?
		burst_mw - s->sustainable_mw : 0;
	s->allowed_mw = s->sustainable_mw +
		(s->credit_mj < burst_headroom ? s->credit_mj : burst_headroom);
	if (min_level) {
		bool raised = false;

		for (i = 0; i < 3; i++) {
			if ((s->active & (1U << i)) && s->level[i] < min_level) {
				s->level[i] = min_level;
				raised = true;
			}
		}
		if (raised) {
			s->change_ns = now;
			return;
		}
	}
	if (s->total_mw > s->allowed_mw + 500) {
		unsigned long long step_ns = (s->total_mw > s->allowed_mw +
			APPLE_PMP_FAST_STEP_EXCESS_MW ||
			pressure >= APPLE_PMP_PRESSURE_HEAVY) ?
			APPLE_PMP_FAST_STEP_NS : APPLE_PMP_STEP_NS;

		if (now < s->change_ns || now - s->change_ns < step_ns)
			return;
		/* Restrict the largest weight-normalized measured consumer that can yield.
		 * An idle CPU does not reserve watts that the GPU could use (or vice versa).
		 */
		for (i = 0; i < 3; i++)
			if ((s->active & (1U << i)) && s->level[i] < 8 && (chosen == 3 ||
			    mw[i] * weight[chosen] > mw[chosen] * weight[i]))
				chosen = i;
		if (chosen < 3)
			s->level[chosen]++;
		s->change_ns = now;
	} else if (s->total_mw < s->allowed_mw - 1000) {
		if (now < s->change_ns || now - s->change_ns < APPLE_PMP_STEP_NS)
			return;
		/* Release the largest weighted restriction, round-robin on ties.
		 * This restores graphics headroom before spending it on CPU stress.
		 * Fault recovery still restores only one step per elapsed interval.
		 */
		apple_pmp_power_release_min(s, now, weight, min_level);
	}
}

static inline void apple_pmp_power_sample(struct apple_pmp_power_policy *s,
					  unsigned long long now,
					  const unsigned int mw[3],
					  int mc, int error)
{
	apple_pmp_power_sample_pressure(s, now, mw, mc, APPLE_PMP_PRESSURE_NONE, error);
}

/* Atomic publication contains the sample time and restriction together.
 * Zero, stale, future or malformed publications all select full protection.
 */
static inline unsigned long long apple_pmp_gpu_budget_pack(unsigned int level,
							 unsigned long long ns)
{
	return ((ns / 1000000ULL) << 4) | (level < 8 ? level : 8);
}

static inline unsigned int apple_pmp_gpu_budget_level(unsigned long long value,
						      unsigned long long now)
{
	if (!value || now / 1000000ULL - (value >> 4) >
	    APPLE_PMP_POWER_STALE_NS / 1000000ULL || (value & 15) > 8)
		return 8;
	return value & 15;
}
/* Provider-serialized consumer epochs. A rail read started for one consumer
 * must never relax the budget of a replacement that attached while it slept.
 */
struct apple_pmp_gpu_lease {
	unsigned long long epoch, publication;
	bool attached;
};

static inline unsigned long long apple_pmp_gpu_lease_attach(struct apple_pmp_gpu_lease *s)
{
	if (s->attached || s->epoch == ~0ULL)
		return 0;
	s->attached = true;
	s->publication = 0;
	return ++s->epoch;
}

static inline void apple_pmp_gpu_lease_detach(struct apple_pmp_gpu_lease *s,
					     unsigned long long epoch)
{
	if (s->epoch == epoch) {
		s->attached = false;
		s->publication = 0;
	}
}

static inline void apple_pmp_gpu_lease_publish(struct apple_pmp_gpu_lease *s,
	unsigned long long epoch, unsigned int level, unsigned long long sample_ns)
{
	/* Invalidation is always safe, including removal/mode changes. */
	if (!sample_ns)
		s->publication = 0;
	else if (s->attached && epoch == s->epoch)
		s->publication = apple_pmp_gpu_budget_pack(level, sample_ns);
}

static inline unsigned int apple_pmp_gpu_lease_level(const struct apple_pmp_gpu_lease *s,
	unsigned long long epoch, unsigned long long now)
{
	return s->attached && s->epoch == epoch ?
		apple_pmp_gpu_budget_level(s->publication, now) : 8;
}
#endif

/**
 * MediMart 2.0 - Phase 3A background recovery jobs.
 *
 * THE THREE JOBS
 * --------------
 *   refunds             retries the outstanding Stripe refunds of the orders whose
 *                       payment arrived too late.
 *   expired-reservations reconciles the Stripe orders whose payment window has
 *                       passed. The reserved stock is only released when Stripe
 *                       CONFIRMS that the Checkout Session expired unpaid, so a
 *                       missing webhook can never sell reserved medicine.
 *   expired-appointments reconciles the Stripe appointments whose reservation
 *                       window has passed. The slot capacity is only released
 *                       when Stripe CONFIRMS that the Checkout Session expired
 *                       unpaid. It NEVER touches a medicine order.
 *   cart-cleanup        removes the purchased cart lines of the orders whose
 *                       cleanup did not finish.
 *
 * SAFETY RULES
 * ------------
 *   1. The scheduler is DISABLED by default. It only starts when
 *      `BACKGROUND_JOBS_ENABLED` is EXACTLY the string `true`.
 *   2. It NEVER starts in `NODE_ENV === 'test'`, whatever the configuration
 *      says. The test suite drives the workers directly.
 *   3. It never starts because the application started: the environment
 *      variable has to be set deliberately by the operator.
 *   4. Every job runs with a BOUNDED batch size and the whole cycle is
 *      bounded, so a run can never take the database hostage.
 *   5. A job never overlaps with itself inside the process.
 *   6. One failing job never prevents the other jobs from being attempted.
 *   7. The jobs use the existing durable leases, conditional updates,
 *      idempotency keys and transaction safeguards, so a retry is safe.
 *
 * CONFIGURATION
 * -------------
 *   BACKGROUND_JOBS_ENABLED      "true" enables the in-process scheduler.
 *                                 Anything else (including unset) disables it.
 *   BACKGROUND_JOBS_INTERVAL_MS  the cycle interval. Default 60000, minimum
 *                                 10000.
 *   BACKGROUND_JOBS_BATCH_SIZE   the batch size of every job. Default 25,
 *                                 maximum 100.
 *
 * To disable the scheduler IMMEDIATELY, set `BACKGROUND_JOBS_ENABLED` to
 * anything other than `true` and restart the process.
 */

// The worker modules are required as OBJECTS, not destructured. The functions
// are therefore resolved when the job actually runs, so a failure of one
// worker can be simulated and isolated from the others.
const refundService = require('./refundService');
const stripeOrderService = require('./stripeOrderService');
const cartCleanupService = require('./cartCleanup');
const appointmentReconciliationService = require('./appointmentReconciliation');

/** The default cycle interval. */
const DEFAULT_INTERVAL_MS = 60 * 1000;

/** The shortest interval that is accepted. */
const MIN_INTERVAL_MS = 10 * 1000;

/** The default batch size of a single job. */
const DEFAULT_BATCH_SIZE = 25;

/** The largest batch size that is accepted. */
const MAX_BATCH_SIZE = 100;

/**
 * The jobs, in the order they are executed.
 *
 * Every entry is INDEPENDENT: a failure of one job never suppresses the
 * others.
 */
const JOB_NAMES = [
    'refunds',
    'expired-reservations',
    'expired-appointments',
    'cart-cleanup',
];

/**
 * Runs ONE job with a bounded batch.
 *
 * @param {string} name the job name
 * @param {{batchSize?: number}} [options]
 * @returns {Promise<{job: string, ok: boolean, result?: object, error?: string}>}
 */
const runJob = async (name, options = {}) => {
    const batchSize = Math.min(
        MAX_BATCH_SIZE,
        Math.max(1, Number.isInteger(options.batchSize) ? options.batchSize : DEFAULT_BATCH_SIZE)
    );

    try {
        if (name === 'refunds') {
            const result = await refundService.processPendingRefunds({ limit: batchSize });
            return { job: name, ok: true, result };
        }
        if (name === 'expired-reservations') {
            const result = await stripeOrderService.expireStaleStripeReservations({ limit: batchSize });
            return { job: name, ok: true, result };
        }
        if (name === 'expired-appointments') {
            // The appointment worker is APPOINTMENT-SPECIFIC: it only ever
            // looks at appointments and never touches a medicine order.
            const result = await appointmentReconciliationService.reconcileStaleAppointments({
                limit: batchSize,
            });
            return { job: name, ok: true, result };
        }
        if (name === 'cart-cleanup') {
            const result = await cartCleanupService.runCartCleanupSweep({ limit: batchSize });
            return { job: name, ok: true, result };
        }
        return { job: name, ok: false, error: 'unknown-job' };
    } catch (err) {
        // The failure is logged WITHOUT any secret and WITHOUT any patient or
        // medical information.
        console.error(`Background job "${name}" failed:`, err && err.code ? err.code : 'error');
        return { job: name, ok: false, error: err && err.code ? err.code : 'error' };
    }
};

/**
 * The jobs that are currently running in this process.
 *
 * It prevents two overlapping runs of the same job.
 */
const runningJobs = new Set();

/**
 * Runs every job once.
 *
 * @param {{batchSize?: number, jobs?: Array<string>}} [options]
 * @returns {Promise<Array<object>>} the result of every job
 */
const runBackgroundJobsOnce = async (options = {}) => {
    const jobs = Array.isArray(options.jobs) && options.jobs.length
        ? options.jobs.filter((name) => JOB_NAMES.includes(name))
        : JOB_NAMES;

    const results = [];
    for (const name of jobs) {
        if (runningJobs.has(name)) {
            results.push({ job: name, ok: false, error: 'already-running' });
            continue;
        }
        runningJobs.add(name);
        try {
            // eslint-disable-next-line no-await-in-loop
            results.push(await runJob(name, options));
        } finally {
            runningJobs.delete(name);
        }
    }
    return results;
};

/**
 * True when the scheduler is enabled by the environment.
 *
 * The setting has to be EXACTLY `true` - an unset, empty or differently
 * spelled value disables the scheduler.
 *
 * @returns {boolean}
 */
const isBackgroundJobsEnabled = () => process.env.BACKGROUND_JOBS_ENABLED === 'true';

/**
 * The configured cycle interval.
 *
 * @returns {number}
 */
const getBackgroundJobsIntervalMs = () => {
    const configured = Number(process.env.BACKGROUND_JOBS_INTERVAL_MS);
    if (!Number.isFinite(configured) || configured <= 0) return DEFAULT_INTERVAL_MS;
    return Math.max(MIN_INTERVAL_MS, configured);
};

/**
 * The configured batch size.
 *
 * @returns {number}
 */
const getBackgroundJobsBatchSize = () => {
    const configured = Number(process.env.BACKGROUND_JOBS_BATCH_SIZE);
    if (!Number.isFinite(configured) || configured <= 0) return DEFAULT_BATCH_SIZE;
    return Math.min(MAX_BATCH_SIZE, Math.max(1, configured));
};

let schedulerHandle = null;

/**
 * Starts the in-process scheduler.
 *
 * It is a NO-OP when the scheduler is disabled or when the process runs the
 * test suite, so the test suite can never trigger a background run.
 *
 * @returns {{stop: () => void, intervalMs: number, batchSize: number}|null} the handle
 */
const startBackgroundJobs = () => {
    if (schedulerHandle) return schedulerHandle;

    if (process.env.NODE_ENV === 'test') {
        // The test suite drives the workers itself. A scheduler would make the
        // results non-deterministic.
        return null;
    }

    if (!isBackgroundJobsEnabled()) {
        console.log('Background jobs are disabled (set BACKGROUND_JOBS_ENABLED=true to enable them).');
        return null;
    }

    const intervalMs = getBackgroundJobsIntervalMs();
    const batchSize = getBackgroundJobsBatchSize();

    const timer = setInterval(() => {
        runBackgroundJobsOnce({ batchSize }).catch((err) => {
            console.error('Background job cycle failed:', err && err.code ? err.code : 'error');
        });
    }, intervalMs);

    // The timer must never hold the process open on its own.
    if (typeof timer.unref === 'function') timer.unref();

    schedulerHandle = {
        stop: () => {
            clearInterval(timer);
            schedulerHandle = null;
        },
        intervalMs,
        batchSize,
    };

    console.log(`Background jobs started (every ${intervalMs} ms, batch size ${batchSize}).`);
    return schedulerHandle;
};

/**
 * Stops the in-process scheduler.
 *
 * @returns {boolean} true when a scheduler was running
 */
const stopBackgroundJobs = () => {
    if (!schedulerHandle) return false;
    schedulerHandle.stop();
    return true;
};

module.exports = {
    DEFAULT_INTERVAL_MS,
    MIN_INTERVAL_MS,
    DEFAULT_BATCH_SIZE,
    MAX_BATCH_SIZE,
    JOB_NAMES,
    runJob,
    runBackgroundJobsOnce,
    isBackgroundJobsEnabled,
    getBackgroundJobsIntervalMs,
    getBackgroundJobsBatchSize,
    startBackgroundJobs,
    stopBackgroundJobs,
};


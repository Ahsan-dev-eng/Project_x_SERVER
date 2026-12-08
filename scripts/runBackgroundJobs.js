/**
 * Runs the MediMart background recovery jobs ONCE.
 *
 * Usage:
 *   node scripts/runBackgroundJobs.js
 *   node scripts/runBackgroundJobs.js --job=refunds
 *   node scripts/runBackgroundJobs.js --job=refunds --job=cart-cleanup
 *   node scripts/runBackgroundJobs.js --batch-size=10
 *
 * The job names are:
 *   refunds              retry the outstanding Stripe refunds
 *   expired-reservations release the stock of expired Stripe reservations
 *   cart-cleanup         finish the cart cleanups that did not complete
 *
 * SAFETY
 * ------
 * The script writes to the CONFIGURED database. It therefore REFUSES to run
 * against a production environment unless `--allow-production` is given
 * explicitly, so a stray invocation can never change production data.
 */

const path = require('path');
const dotenv = require('dotenv');
const mongoose = require('mongoose');

dotenv.config({ path: path.join(__dirname, '..', '.env.local') });
dotenv.config();

const { runBackgroundJobsOnce, JOB_NAMES } = require('../services/backgroundJobs');

const args = process.argv.slice(2);
const allowProduction = args.includes('--allow-production');
const batchArg = args.find((arg) => arg.startsWith('--batch-size='));
const batchSize = batchArg ? Number(batchArg.split('=')[1]) : undefined;
const requestedJobs = args
    .filter((arg) => arg.startsWith('--job='))
    .map((arg) => arg.split('=')[1])
    .filter((name) => JOB_NAMES.includes(name));

if (process.env.NODE_ENV === 'production' && !allowProduction) {
    console.error(
        'Refusing to run against a production environment. '
        + 'Re-run with --allow-production if that is really what you want.'
    );
    process.exit(1);
}

const run = async () => {
    await mongoose.connect(process.env.MONGODB_URI);
    console.log(`Connected to ${mongoose.connection.name}`);

    const results = await runBackgroundJobsOnce({
        jobs: requestedJobs,
        batchSize,
    });

    results.forEach((result) => {
        const summary = result.ok
            ? JSON.stringify(result.result)
            : `failed (${result.error})`;
        console.log(`${result.ok ? 'OK  ' : 'FAIL'} ${result.job}: ${summary}`);
    });

    await mongoose.disconnect();
    process.exit(results.some((result) => !result.ok) ? 1 : 0);
};

run().catch(async (err) => {
    console.error('Background job run failed:', err && err.code ? err.code : 'error');
    try {
        await mongoose.disconnect();
    } catch (disconnectError) {
        // The connection is already gone - nothing else to do.
    }
    process.exit(1);
});

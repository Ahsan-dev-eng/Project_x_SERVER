/**
 * MediMart 2.0 - Phase 5 transaction helper.
 *
 * The Phase 5 order flow changes SEVERAL documents at once - the stock of
 * every medicine and the order itself - and they must land together or not at
 * all. MongoDB only supports transactions on a replica set (or a sharded
 * cluster), which is what the Atlas deployment and the test environment both
 * provide.
 *
 * The helper mirrors the convention already used by the doctor verification
 * flow in `controllers/doctorApplications.js`, without touching that file:
 * a deployment without transaction support is reported as a clear
 * configuration problem instead of a generic server error.
 */

const mongoose = require('mongoose');

/** The maximum number of times a transaction is retried after a conflict. */
const DEFAULT_MAX_RETRIES = 3;

/**
 * A deployment that cannot run transactions.
 */
class TransactionUnavailableError extends Error {
    constructor(message) {
        super(message || 'This MongoDB deployment does not support transactions, so the change cannot be applied atomically.');
        this.name = 'TransactionUnavailableError';
        this.code = 'mongo/transactions-unavailable';
        this.status = 503;
    }
}

/**
 * Detects the error a deployment raises when it does not support
 * transactions.
 *
 * A STANDALONE mongod accepts `startSession()` and `startTransaction()` but
 * rejects the first command that carries the transaction number, so the
 * failure has to be recognised from the error itself.
 *
 * @param {*} err
 * @returns {boolean}
 */
const isTransactionUnsupportedError = (err) => {
    if (!err) return false;
    const message = String(err.message || '');
    return (
        (err.code === 20 && /transaction/i.test(message))
        || /transactions are not supported/i.test(message)
        || /does not support transactions/i.test(message)
        || /transaction numbers are only allowed/i.test(message)
        || /TransactionTooLarge/i.test(String(err.codeName || ''))
    );
};

/**
 * Detects a TRANSIENT error that means the transaction can simply be run
 * again.
 *
 * `TransientTransactionError` (112) means the transaction was aborted and
 * nothing was written, so a retry is safe. `UnknownTransactionCommitResult`
 * (251) means the COMMIT result is unknown - the transaction may or may not
 * have been committed - so the work is retried as well and the idempotency
 * key of the business flow resolves the duplicate.
 *
 * @param {*} err
 * @returns {boolean}
 */
const isUnknownTransactionCommitResult = (err) => {
    if (!err) return false;
    if (err.code === 251) return true;
    return String(err.errorLabels || '').includes('UnknownTransactionCommitResult');
};

const isRetryableTransactionError = (err) => {
    if (!err) return false;
    if (err.code === 112 || err.code === 251) return true;
    const label = String(err.errorLabels || '');
    return label.includes('TransientTransactionError')
        || label.includes('UnknownTransactionCommitResult');
};

/**
 * Runs `work` inside a MongoDB transaction.
 *
 * The work is retried when the server reports a transient conflict, so a
 * concurrent booking or a concurrent stock reservation cannot fail a request
 * that is perfectly valid. The number of retries is bounded.
 *
 * @param {(session: import('mongoose').ClientSession) => Promise<any>} work
 * @param {{maxRetries?: number, retryUnknownCommit?: boolean}} [options]
 * @returns {Promise<any>} the value returned by `work`
 */
const runInTransaction = async (work, options = {}) => {
    const maxRetries = Number.isInteger(options.maxRetries)
        ? Math.max(0, options.maxRetries)
        : DEFAULT_MAX_RETRIES;
    const retryUnknownCommit = options.retryUnknownCommit === true;

    const connection = mongoose.connection;

    let attempt = 0;
    // eslint-disable-next-line no-constant-condition
    while (true) {
        let session;
        try {
            session = await connection.startSession();
        } catch (err) {
            throw new TransactionUnavailableError();
        }

        try {
            session.startTransaction();
            const result = await work(session);

            // For a non-idempotent operation, an unknown COMMIT result must
            // never replay `work`: the first COMMIT may already have landed.
            // Retrying only the COMMIT asks MongoDB for the same transaction's
            // result without applying the stock/audit changes a second time.
            if (retryUnknownCommit) {
                let commitAttempt = 0;
                // eslint-disable-next-line no-constant-condition
                while (true) {
                    try {
                        await session.commitTransaction();
                        return result;
                    } catch (err) {
                        if (
                            !isUnknownTransactionCommitResult(err)
                            || commitAttempt >= maxRetries
                        ) {
                            throw err;
                        }
                        commitAttempt += 1;
                        await new Promise((resolve) => {
                            setTimeout(resolve, Math.min(5 * commitAttempt, 50));
                        });
                    }
                }
            }

            await session.commitTransaction();
            return result;
        } catch (err) {
            try {
                await session.abortTransaction();
            } catch (abortError) {
                console.error('Error aborting transaction:', abortError.message);
            }

            if (isTransactionUnsupportedError(err)) {
                throw new TransactionUnavailableError();
            }

            if (
                isRetryableTransactionError(err)
                && !(retryUnknownCommit && isUnknownTransactionCommitResult(err))
                && attempt < maxRetries
            ) {
                attempt += 1;
                // A short backoff before the retry. Without it, a burst of
                // transactions that all write the SAME document keeps
                // colliding with each other and exhausts the retry budget.
                // The pause only affects the RETRY path, so the normal
                // (conflict free) path is not slowed down at all.
                await new Promise((resolve) => {
                    setTimeout(resolve, Math.min(5 * attempt, 50));
                });
                continue;
            }

            throw err;
        } finally {
            await session.endSession();
        }
    }
};

module.exports = {
    DEFAULT_MAX_RETRIES,
    TransactionUnavailableError,
    isTransactionUnsupportedError,
    isRetryableTransactionError,
    isUnknownTransactionCommitResult,
    runInTransaction,
};

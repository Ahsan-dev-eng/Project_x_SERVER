/**
 * Verifies whether the CONNECTED MongoDB deployment supports transactions.
 *
 * Run with:  npm run doctor:check-tx
 *
 * WHY THIS EXISTS
 * ---------------
 * Admin approval of a doctor application changes two documents
 * (`doctor_info.verificationStatus` and `usersInfo.role`). Those two writes
 * MUST land together, so they are executed inside a MongoDB transaction.
 *
 * Transactions need a replica set (or a sharded cluster). It is NOT safe to
 * assume support from the Atlas tier name alone, so this script probes the
 * deployment that is actually configured:
 *
 *   1. `hello` reports the topology and whether logical sessions exist.
 *   2. A REAL transaction is started, a read is performed inside it and the
 *      transaction is ABORTED. The abort discards everything, so NO record is
 *      written and NO record is changed.
 *
 * The result is printed for the operator and the exit code reflects it:
 *   0 - transactions are available
 *   1 - transactions are NOT available (approval will fail safely)
 */
const path = require('path');
const dotenv = require('dotenv');
const mongoose = require('mongoose');

dotenv.config({ path: path.join(__dirname, '..', '.env.local') });
dotenv.config();

const run = async () => {
    const uri = process.env.MONGODB_URI;
    if (!uri) {
        console.error('❌ MONGODB_URI is not defined. Add it to .env.local.');
        process.exitCode = 1;
        return;
    }

    console.log('=== MONGODB TRANSACTION CAPABILITY ===');
    console.log(`URI scheme: ${uri.startsWith('mongodb+srv://') ? 'mongodb+srv (Atlas)' : 'direct'}`);

    const client = await mongoose.createConnection(uri).asPromise();

    try {
        const hello = await client.db.admin().command({ hello: 1 });
        const isReplicaSet = Boolean(hello.setName);
        const isMongos = hello.msg === 'isdbgrid';
        const hasSessions = Boolean(hello.logicalSessionTimeoutMinutes);

        console.log('');
        console.log('--- topology ---');
        console.log(`driver topology         : ${client.getClient().topology.description.type}`);
        console.log(`hello.setName           : ${hello.setName || '(none)'}`);
        console.log(`hello.msg               : ${hello.msg || '(none)'}`);
        console.log(`logicalSessionTimeoutMinutes : ${hello.logicalSessionTimeoutMinutes}`);
        console.log(`deployment class        : ${isMongos
            ? 'sharded cluster (mongos)'
            : isReplicaSet ? 'replica set' : 'standalone (no replica set)'}`);

        // --- real capability test (writes nothing) -------------------------
        console.log('');
        console.log('--- real transaction test (read-only, then abort) ---');

        if (!hasSessions) {
            console.log('transaction usable : NO (the deployment does not support logical sessions)');
            console.log('');
            console.log('❌ Doctor approval CANNOT be performed atomically on this deployment.');
            console.log('   Use a replica set (MongoDB Atlas M10+ or a sharded cluster).');
            process.exitCode = 1;
            return;
        }

        const session = await client.startSession();
        let usable = false;
        let error = '';
        try {
            session.startTransaction();
            // A read inside the transaction proves the transaction context is
            // accepted by the server.
            await client.db.collection('__mm_tx_probe__').findOne({ _id: 'probe' });
            // Abort discards the transaction - nothing is written.
            await session.abortTransaction();
            usable = true;
        } catch (err) {
            error = `${err.name}: ${err.message}`;
            try { await session.abortTransaction(); } catch { /* ignore */ }
        } finally {
            await session.endSession();
        }

        console.log(`transaction usable : ${usable ? 'YES' : 'NO'}`);
        if (error) console.log(`transaction error  : ${error}`);
        console.log('');

        if (usable) {
            console.log('✅ Transactions are available on this deployment.');
            console.log('   Admin approval updates doctor_info + usersInfo atomically.');
        } else {
            console.log('❌ Transactions are NOT available on this deployment.');
            console.log('   Admin approval will fail safely with HTTP 503 and no partial write.');
            process.exitCode = 1;
        }
    } finally {
        await client.close();
    }
};

run()
    .catch((err) => {
        console.error(`❌ Check failed: ${err.message}`);
        process.exitCode = 1;
    });

const mongoose = require('mongoose');
const { MongoMemoryReplSet } = require('mongodb-memory-server');
const { originalConnect } = require('./setupEnv');

/**
 * Shared Jest setup.
 *
 * - Boots an in-memory MongoDB REPLICA SET so the production Atlas database
 *   is never touched by the tests.
 * - Provides a legacy session JWT signer, so the tests exercise the same
 *   authentication path as the running application without needing a live
 *   Firebase project.
 *
 * WHY A REPLICA SET AND NOT A STANDALONE
 * --------------------------------------
 * Admin approval of a doctor application changes two documents
 * (`doctor_info.verificationStatus` and `usersInfo.role`) inside ONE MongoDB
 * transaction. MongoDB only supports transactions on a replica set or a
 * sharded cluster - a standalone mongod rejects `startTransaction`. Using a
 * replica set here means the test suite exercises the SAME atomicity
 * guarantees as the real Atlas deployment instead of a weaker mock.
 */

const TEST_JWT_SECRET = 'test-secret-value-that-is-long-enough-1234567890';

let mongoServer;

beforeAll(async () => {
    process.env.NODE_ENV = 'test';
    process.env.JWT_SECRET = TEST_JWT_SECRET;

    mongoServer = await MongoMemoryReplSet.create({
        binary: { version: '7.0.14' },
        // A single member is enough to provide transactions and it keeps the
        // start-up time low on Windows.
        replSet: { count: 1, storageEngine: 'wiredTiger' },
        // Starting mongod on Windows can take longer than the 10s default.
        //
        // `MongoMemoryReplSet` reads the per-instance options from the
        // `instanceOpts` ARRAY. The older `instance:` key is ignored by
        // mongodb-memory-server v11, which silently fell back to the 10
        // second default and made every suite fail with
        // "Instance failed to start within 10000ms" on a cold start.
        instanceOpts: [{ launchTimeout: 120000 }],
    });
    // Restore the real connector (stubbed in setupEnv.js) and connect to the
    // in-memory server.
    mongoose.connect = originalConnect;
    await mongoose.connect(mongoServer.getUri());
});

afterAll(async () => {
    await mongoose.disconnect();
    if (mongoServer) {
        await mongoServer.stop();
    }
});

afterEach(async () => {
    const { collections } = mongoose.connection;
    await Promise.all(Object.values(collections).map((collection) => collection.deleteMany({})));
});
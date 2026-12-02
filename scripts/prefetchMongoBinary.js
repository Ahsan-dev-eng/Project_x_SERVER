/**
 * Pre-downloads the MongoDB binary used by `mongodb-memory-server`.
 *
 * Run once before the Jest suites so the first test run does not have to
 * download the binary (which can take several minutes on a cold cache).
 *
 * Run with:  node scripts/prefetchMongoBinary.js
 */
const { MongoMemoryServer } = require('mongodb-memory-server');

MongoMemoryServer.create({ binary: { version: '7.0.14' } })
    .then(async (server) => {
        console.log('MongoDB binary ready at', server.getUri());
        await server.stop();
        process.exit(0);
    })
    .catch((err) => {
        console.error('Could not prepare the MongoDB binary:', err.message);
        process.exit(1);
    });
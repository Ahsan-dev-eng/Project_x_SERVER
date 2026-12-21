const mongoose = require('mongoose');

const app = require('../index');
const { anon } = require('./helpers');

/**
 * Focused checks for the Render health endpoint (GET /health).
 *
 * These run against the in-memory MongoDB started by tests/setup.js, exactly
 * like the rest of the test suite, and never touch production MongoDB Atlas.
 */
describe('GET /health', () => {
    test('answers 200 with { status, timestamp } when MongoDB is connected', async () => {
        const response = await anon(app).get('/health');

        expect(response.status).toBe(200);
        expect(response.body.status).toBe('ok');
        expect(typeof response.body.timestamp).toBe('string');
        // The timestamp must be a valid ISO-8601 instant.
        expect(new Date(response.body.timestamp).toISOString()).toBe(response.body.timestamp);
    });

    test('answers 503 when MongoDB is not ready', async () => {
        // Simulate a disconnected MongoDB by overriding the live connection
        // state for this test only. The real connection stays open.
        const connection = mongoose.connection;
        const originalReadyState = connection.readyState;

        try {
            Object.defineProperty(connection, 'readyState', {
                value: 0,
                writable: true,
                configurable: true,
            });

            const response = await anon(app).get('/health');

            expect(response.status).toBe(503);
            expect(response.body.status).toBe('unavailable');
            expect(typeof response.body.timestamp).toBe('string');
        } finally {
            Object.defineProperty(connection, 'readyState', {
                value: originalReadyState,
                writable: true,
                configurable: true,
            });
        }
    });

    test('exposes no credentials, connection strings or internals', async () => {
        const response = await anon(app).get('/health');

        expect(response.status).toBe(200);
        expect(response.body).toEqual({
            status: 'ok',
            timestamp: expect.any(String),
        });
        expect(response.body).not.toHaveProperty('uri');
        expect(response.body).not.toHaveProperty('connectionString');
        expect(response.body).not.toHaveProperty('error');
        expect(response.body).not.toHaveProperty('stack');
    });
});

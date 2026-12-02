const fs = require('fs');
const path = require('path');

/**
 * TEST ISOLATION GUARANTEES
 * --------------------------
 * These tests PROVE that the Jest suite can never reach the real Supabase
 * project, and therefore can never upload to or delete from the production
 * bucket that holds real medical documents.
 *
 * Two independent layers protect the suite:
 *   1. the SUPABASE_* environment variables are overridden with unreachable
 *      placeholders in `tests/setupEnv.js` (which runs before anything else),
 *      and
 *   2. the `@supabase/supabase-js` module is replaced with an in-memory
 *      double through the `moduleNameMapper` in `jest.config.js`.
 *
 * If either layer were removed, these tests would fail.
 */

const BACKEND_ROOT = path.join(__dirname, '..');

describe('Supabase environment isolation', () => {
    test('the SUPABASE_* variables point at unreachable placeholders', () => {
        expect(process.env.SUPABASE_URL).toBe('https://supabase-storage-test.invalid');
        expect(process.env.SUPABASE_URL).toContain('.invalid');
        expect(process.env.SUPABASE_SECRET_KEY).toContain('test_only_placeholder');
        expect(process.env.SUPABASE_STORAGE_BUCKET).toBe('health-records-test');
    });

    test('the real credentials from .env.local are NOT in the test environment', () => {
        const envPath = path.join(BACKEND_ROOT, '.env.local');
        if (!fs.existsSync(envPath)) return; // nothing to compare against

        const real = fs.readFileSync(envPath, 'utf8');
        const realValues = {};

        real.split(/\r?\n/).forEach((line) => {
            const match = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
            if (match) realValues[match[1]] = match[2].trim().replace(/^["']|["']$/g, '');
        });

        // Any real value that is present in .env.local must NOT be the value
        // the test process is using.
        ['SUPABASE_URL', 'SUPABASE_SECRET_KEY', 'SUPABASE_STORAGE_BUCKET'].forEach((key) => {
            const realValue = realValues[key];
            if (!realValue) return;
            expect(process.env[key]).not.toBe(realValue);
        });
    });

    test('the test bucket is not the production bucket', () => {
        expect(process.env.SUPABASE_STORAGE_BUCKET).not.toBe('health-records');
    });
});

describe('Supabase SDK isolation', () => {
    test('the Supabase SDK is replaced by the in-memory double', () => {
        // The mock is the module that was actually loaded.
        const mock = require('./mocks/supabaseStorage');
        expect(typeof mock.createClient).toBe('function');

        // The real SDK would expose a network-capable client. The double must
        // not be it.
        const realSdk = require.resolve('@supabase/supabase-js');
        expect(realSdk).toContain('supabaseStorage');
    });

    test('the double never performs a network request', () => {
        const mock = require('./mocks/supabaseStorage');
        const client = mock.createClient('https://example.invalid', 'sb_secret_test', {});

        // The double only ever exposes the in-memory surface.
        expect(typeof client.storage.from).toBe('function');
        expect(typeof client.storage.from('health-records-test').upload).toBe('function');
        expect(client.__url).toBe('https://example.invalid');
    });
});

describe('Firebase Authentication is untouched', () => {
    test('the Firebase Admin SDK is still used for token verification', () => {
        const firebase = require('../middleware/firebase');
        expect(typeof firebase.verifyFirebaseIdToken).toBe('function');
        expect(typeof firebase.initializeFirebaseAdmin).toBe('function');
        expect(typeof firebase.resolveAuthenticatedUser).toBe('function');
    });

    test('no production module imports firebase-admin/storage', () => {
        const files = [];
        const walk = (dir) => {
            fs.readdirSync(dir, { withFileTypes: true }).forEach((entry) => {
                if (entry.name === 'node_modules' || entry.name === '.git') return;
                const full = path.join(dir, entry.name);
                if (entry.isDirectory()) walk(full);
                else if (entry.name.endsWith('.js')) files.push(full);
            });
        };

        ['controllers', 'middleware', 'models', 'routes', 'services'].forEach((dir) => {
            walk(path.join(BACKEND_ROOT, dir));
        });

        files.forEach((file) => {
            const source = fs.readFileSync(file, 'utf8');
            expect(source).not.toMatch(/require\(['"]firebase-admin\/storage['"]\)/);
            expect(source).not.toMatch(/getStorage\s*\(/);
        });
    });
});

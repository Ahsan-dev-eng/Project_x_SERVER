const documentService = require('../services/documentService');

/**
 * Regression tests for the storage error handling.
 *
 * THE BUG
 * -------
 * The Supabase SDK reports the service specific code as a STRING
 * (`statusCode: "415"`) and the HTTP status as a NUMBER (`status: 400`).
 * The old `toStorageError()` copied that STRING onto `err.status`, and
 * Express 5 THROWS when `res.status()` is given a non-integer:
 *
 *     throw new TypeError(`Invalid status code: ${JSON.stringify(code)}...`)
 *
 * The TypeError escaped the controller's own catch block and landed on the
 * global error handler, which answered every failure with the useless
 * `{"error":"Internal server error"}`.
 *
 * These tests pin the fixed behaviour so it can never regress.
 */

describe('toHttpStatus', () => {
    test('a numeric status inside the 4xx/5xx range is kept', () => {
        expect(documentService.toHttpStatus(415)).toBe(415);
        expect(documentService.toHttpStatus(404)).toBe(404);
        expect(documentService.toHttpStatus(503)).toBe(503);
        expect(documentService.toHttpStatus(599)).toBe(599);
    });

    test('a STRING status is converted to an integer', () => {
        const converted = documentService.toHttpStatus('415');
        expect(converted).toBe(415);
        expect(typeof converted).toBe('number');
        expect(Number.isInteger(converted)).toBe(true);
    });

    test('a string status with surrounding whitespace is converted', () => {
        expect(documentService.toHttpStatus('  404  ')).toBe(404);
    });

    test('a numeric STRING status is converted to a real number', () => {
        const converted = documentService.toHttpStatus('503');
        expect(converted).toBe(503);
        expect(typeof converted).toBe('number');
    });

    test('an invalid value falls back to 500', () => {
        expect(documentService.toHttpStatus(undefined)).toBe(500);
        expect(documentService.toHttpStatus(null)).toBe(500);
        expect(documentService.toHttpStatus('')).toBe(500);
        expect(documentService.toHttpStatus('not a status')).toBe(500);
        expect(documentService.toHttpStatus({})).toBe(500);
        expect(documentService.toHttpStatus([])).toBe(500);
        expect(documentService.toHttpStatus(NaN)).toBe(500);
        expect(documentService.toHttpStatus(415.5)).toBe(500);
    });

    test('a status outside 400-599 is rejected', () => {
        expect(documentService.toHttpStatus(200)).toBe(500);
        expect(documentService.toHttpStatus(302)).toBe(500);
        expect(documentService.toHttpStatus(600)).toBe(500);
        expect(documentService.toHttpStatus('200')).toBe(500);
        expect(documentService.toHttpStatus('999')).toBe(500);
    });

    test('a Postgres error code is not mistaken for an HTTP status', () => {
        // "23505" is a Postgres unique-violation code, not an HTTP status.
        expect(documentService.toHttpStatus('23505')).toBe(500);
    });

    test('the fallback can be overridden', () => {
        expect(documentService.toHttpStatus('nope', 503)).toBe(503);
        expect(documentService.toHttpStatus('nope', null)).toBeNull();
    });
});

describe('toStorageError', () => {
    test('a STRING statusCode becomes an integer status', () => {
        const err = documentService.toStorageError(
            { status: 400, statusCode: '415', message: 'mime type application/pdf is not supported' },
            'fallback'
        );
        expect(err.status).toBe(415);
        expect(typeof err.status).toBe('number');
        expect(err.message).toBe('mime type application/pdf is not supported');
    });

    test('a numeric statusCode is kept as an integer', () => {
        const err = documentService.toStorageError(
            { status: 415, statusCode: 415, message: 'boom' },
            'fallback'
        );
        expect(err.status).toBe(415);
    });

    test('the numeric status is used when the statusCode is unusable', () => {
        const err = documentService.toStorageError(
            { status: 403, statusCode: '23505', message: 'new row violates row-level security policy' },
            'fallback'
        );
        expect(err.status).toBe(403);
    });

    test('a missing object is reported as 404', () => {
        const err = documentService.toStorageError(
            { status: 400, statusCode: '404', message: 'Object not found' },
            'fallback'
        );
        expect(err.status).toBe(404);
        expect(err.code).toBe('storage/not-found');
    });

    test('a missing object is detected from the message too', () => {
        const err = documentService.toStorageError(
            { status: 400, statusCode: '400', message: 'Bucket not found' },
            'fallback'
        );
        expect(err.status).toBe(404);
        expect(err.code).toBe('storage/not-found');
    });

    test('an unusable status falls back to 500', () => {
        const err = documentService.toStorageError({ message: 'boom' }, 'fallback');
        expect(err.status).toBe(500);
        expect(err.code).toBe('storage/error');
    });

    test('the fallback message is used when the error has none', () => {
        const err = documentService.toStorageError({}, 'The document could not be stored');
        expect(err.message).toBe('The document could not be stored');
    });

    test('the original error is kept as the cause', () => {
        const original = new Error('boom');
        const err = documentService.toStorageError(original, 'fallback');
        expect(err.cause).toBe(original);
    });
});

describe('toSafeErrorMessage', () => {
    test('a meaningful message is preserved', () => {
        expect(documentService.toSafeErrorMessage(
            new Error('mime type application/pdf is not supported'), 'fallback'
        )).toBe('mime type application/pdf is not supported');
    });

    test('a credential is redacted', () => {
        const message = documentService.toSafeErrorMessage(
            new Error('failed with key sb_secret_abcdefghijklmnopqrstuvwxyz'), 'fallback'
        );
        expect(message).not.toContain('sb_secret_abcdefghijklmnopqrstuvwxyz');
        expect(message).toContain('[redacted]');
    });

    test('a JWT is redacted', () => {
        const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.abc123';
        const message = documentService.toSafeErrorMessage(new Error(`token ${jwt}`), 'fallback');
        expect(message).not.toContain(jwt);
    });

    test('a multi-line message is flattened to one line', () => {
        const message = documentService.toSafeErrorMessage(
            new Error('line one\n    at Object.upload (file.js:1:1)'), 'fallback'
        );
        expect(message).not.toContain('\n');
    });

    test('a very long message is truncated', () => {
        const message = documentService.toSafeErrorMessage(new Error('x'.repeat(1000)), 'fallback');
        expect(message.length).toBeLessThanOrEqual(300);
    });

    test('the fallback is used when there is no message', () => {
        expect(documentService.toSafeErrorMessage(new Error(''), 'fallback')).toBe('fallback');
        expect(documentService.toSafeErrorMessage({}, 'fallback')).toBe('fallback');
        expect(documentService.toSafeErrorMessage(null, 'fallback')).toBe('fallback');
    });
});

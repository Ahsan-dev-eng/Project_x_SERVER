const mongoose = require('mongoose');
const app = require('../index');
const { Medicine, InventoryAuditLog } = require('../models');
const { createPatient, createAdmin, asUser } = require('./helpers');

/**
 * Focused coverage for the Admin inventory adjustment and audit-history APIs.
 * The existing reservation/release/consumption suites remain the source of
 * truth for the order inventory lifecycle.
 */
const createMedicine = async (overrides = {}) => Medicine.create({
    medicine_name: 'Admin Inventory Medicine',
    price: 10,
    onHand: 10,
    reservedStock: 0,
    ...overrides,
});

const stockUrl = (medicine) => `/medicine_info/${medicine._id}/stock`;

describe('Phase 5.5A - Admin inventory APIs', () => {
    afterEach(() => {
        jest.restoreAllMocks();
    });

    test('a non-admin cannot adjust stock or read audit history', async () => {
        const { token } = await createPatient();
        const medicine = await createMedicine();

        const adjustment = await asUser(app, token)
            .patch(stockUrl(medicine))
            .send({ operation: 'set', onHand: 20, reason: 'Unauthorized change' });
        const history = await asUser(app, token)
            .get('/admin/inventory/audit-history');

        expect(adjustment.status).toBe(403);
        expect(history.status).toBe(403);
        expect((await Medicine.findById(medicine._id).lean()).onHand).toBe(10);
        expect(await InventoryAuditLog.countDocuments()).toBe(0);
    });

    test('an Admin can initialize unknown stock and adjust it without changing reservedStock', async () => {
        const admin = await createAdmin('inventory-admin@example.com');
        const medicine = await createMedicine({ onHand: null, reservedStock: 4 });

        const initialized = await asUser(app, admin.token)
            .patch(stockUrl(medicine))
            .send({ operation: 'set', onHand: 12, reason: 'Verified stock count' });
        expect(initialized.status).toBe(200);
        expect(initialized.body).toMatchObject({
            medicineId: medicine._id.toString(),
            operation: 'set',
            previousOnHand: null,
            previousReserved: 4,
            newOnHand: 12,
            newReserved: 4,
        });

        const adjusted = await asUser(app, admin.token)
            .patch(stockUrl(medicine))
            .send({ operation: 'adjust', delta: -2, reason: 'Damaged units' });
        expect(adjusted.status).toBe(200);
        expect(adjusted.body).toMatchObject({
            operation: 'adjust',
            previousOnHand: 12,
            previousReserved: 4,
            newOnHand: 10,
            newReserved: 4,
        });

        const stored = await Medicine.findById(medicine._id).lean();
        expect(stored.onHand).toBe(10);
        expect(stored.reservedStock).toBe(4);

        const audits = await InventoryAuditLog.find({ medicineId: medicine._id })
            .sort({ occurredAt: 1, _id: 1 })
            .lean();
        expect(audits).toHaveLength(2);
        expect(audits[0]).toMatchObject({
            action: 'set',
            reason: 'Verified stock count',
            previousOnHand: null,
            previousReserved: 4,
            newOnHand: 12,
            newReserved: 4,
            actorId: admin.user._id,
            actorRole: 'Admin',
        });
        expect(audits[1]).toMatchObject({
            action: 'adjust',
            reason: 'Damaged units',
            previousOnHand: 12,
            previousReserved: 4,
            newOnHand: 10,
            newReserved: 4,
            quantityDelta: -2,
            actorId: admin.user._id,
            actorRole: 'Admin',
        });
    });

    test('invalid, negative, unknown-stock and reservedStock requests are refused without an audit', async () => {
        const admin = await createAdmin('inventory-validator-admin@example.com');
        const known = await createMedicine({ onHand: 2, reservedStock: 3 });
        const unknown = await createMedicine({ onHand: null });
        const legacyUnknown = await Medicine.collection.insertOne({
            medicine_name: 'Legacy Unknown Admin Stock',
            price: 10,
            reservedStock: 0,
        });

        const negativeSet = await asUser(app, admin.token)
            .patch(stockUrl(known))
            .send({ operation: 'set', onHand: -1, reason: 'Invalid count' });
        const negativeAdjustment = await asUser(app, admin.token)
            .patch(stockUrl(known))
            .send({ operation: 'adjust', delta: -3, reason: 'Too many units' });
        const unknownAdjustment = await asUser(app, admin.token)
            .patch(stockUrl(unknown))
            .send({ operation: 'adjust', delta: 1, reason: 'Unknown base' });
        const legacyUnknownAdjustment = await asUser(app, admin.token)
            .patch(`/medicine_info/${legacyUnknown.insertedId}/stock`)
            .send({ operation: 'adjust', delta: 1, reason: 'Legacy unknown base' });
        const directReservedWrite = await asUser(app, admin.token)
            .patch(stockUrl(known))
            .send({
                operation: 'set',
                onHand: 10,
                reservedStock: 99,
                reason: 'Reserved write attempt',
            });

        expect(negativeSet.status).toBe(400);
        expect(negativeAdjustment.status).toBe(409);
        expect(negativeAdjustment.body.code).toBe('stock/negative');
        expect(unknownAdjustment.status).toBe(409);
        expect(unknownAdjustment.body.code).toBe('stock/unknown');
        expect(legacyUnknownAdjustment.status).toBe(409);
        expect(legacyUnknownAdjustment.body.code).toBe('stock/unknown');
        expect(directReservedWrite.status).toBe(400);
        expect((await Medicine.findById(known._id).lean()).onHand).toBe(2);
        expect((await Medicine.findById(unknown._id).lean()).onHand).toBeNull();
        expect(await Medicine.collection.findOne({ _id: legacyUnknown.insertedId }))
            .not.toHaveProperty('onHand');
        expect(await InventoryAuditLog.countDocuments()).toBe(0);
    });

    test('concurrent Admin adjustments compose without losing updates or changing reservedStock', async () => {
        const admin = await createAdmin('inventory-concurrency-admin@example.com');
        const medicine = await createMedicine({ onHand: 10, reservedStock: 3 });

        const responses = await Promise.all(Array.from({ length: 6 }, () => (
            asUser(app, admin.token)
                .patch(stockUrl(medicine))
                .send({ operation: 'adjust', delta: 1, reason: 'Concurrent count' })
        )));

        expect(responses.every((response) => response.status === 200)).toBe(true);
        const stored = await Medicine.findById(medicine._id).lean();
        expect(stored.onHand).toBe(16);
        expect(stored.reservedStock).toBe(3);

        const audits = await InventoryAuditLog.find({ medicineId: medicine._id })
            .sort({ previousOnHand: 1 })
            .lean();
        expect(audits).toHaveLength(6);
        expect(audits.map((audit) => [
            audit.previousOnHand,
            audit.newOnHand,
        ])).toEqual([
            [10, 11],
            [11, 12],
            [12, 13],
            [13, 14],
            [14, 15],
            [15, 16],
        ]);
        expect(audits.every((audit) => (
            audit.previousReserved === 3
            && audit.newReserved === 3
        ))).toBe(true);
    });

    test('an unknown commit result retries only the commit and does not replay the stock operation', async () => {
        const admin = await createAdmin('inventory-commit-admin@example.com');
        const medicine = await createMedicine({ onHand: 8, reservedStock: 1 });
        const originalStartSession = mongoose.connection.startSession.bind(mongoose.connection);
        const originalInsertMany = jest.spyOn(InventoryAuditLog, 'insertMany');
        let commitCalls = 0;

        jest.spyOn(mongoose.connection, 'startSession').mockImplementation(async () => {
            const session = await originalStartSession();
            const originalCommit = session.commitTransaction.bind(session);
            session.commitTransaction = async () => {
                commitCalls += 1;
                if (commitCalls === 1) {
                    const error = new Error('simulated unknown commit result');
                    error.code = 251;
                    error.errorLabels = ['UnknownTransactionCommitResult'];
                    throw error;
                }
                return originalCommit();
            };
            return session;
        });

        const response = await asUser(app, admin.token)
            .patch(stockUrl(medicine))
            .send({ operation: 'adjust', delta: 2, reason: 'Commit retry check' });

        expect(response.status).toBe(200);
        expect(commitCalls).toBe(2);
        expect(originalInsertMany).toHaveBeenCalledTimes(1);
        expect((await Medicine.findById(medicine._id).lean()).onHand).toBe(10);
        expect((await Medicine.findById(medicine._id).lean()).reservedStock).toBe(1);
        expect(await InventoryAuditLog.countDocuments({ medicineId: medicine._id })).toBe(1);
    });

    test('a failed audit write rolls stock back, and audit history is paginated newest first', async () => {
        const admin = await createAdmin('inventory-audit-admin@example.com');
        const medicine = await createMedicine({ onHand: 6, reservedStock: 2 });
        jest.spyOn(InventoryAuditLog, 'insertMany').mockRejectedValueOnce(
            new Error('simulated audit failure')
        );

        const failed = await asUser(app, admin.token)
            .patch(stockUrl(medicine))
            .send({ operation: 'set', onHand: 15, reason: 'Rollback check' });

        expect(failed.status).toBe(500);
        const rolledBack = await Medicine.findById(medicine._id).lean();
        expect(rolledBack.onHand).toBe(6);
        expect(rolledBack.reservedStock).toBe(2);
        expect(await InventoryAuditLog.countDocuments()).toBe(0);

        const otherMedicine = await createMedicine();
        await InventoryAuditLog.create([
            {
                medicineId: medicine._id,
                action: 'set',
                reason: 'Oldest',
                occurredAt: new Date('2026-01-01T00:00:00.000Z'),
            },
            {
                medicineId: otherMedicine._id,
                action: 'set',
                reason: 'Newest',
                occurredAt: new Date('2026-01-03T00:00:00.000Z'),
            },
            {
                medicineId: medicine._id,
                action: 'adjust',
                reason: 'Middle',
                occurredAt: new Date('2026-01-02T00:00:00.000Z'),
            },
        ]);

        const firstPage = await asUser(app, admin.token)
            .get('/admin/inventory/audit-history?page=1&limit=2');
        expect(firstPage.status).toBe(200);
        expect(firstPage.body).toMatchObject({ total: 3, page: 1, pages: 2 });
        expect(firstPage.body.auditLogs.map((audit) => audit.reason))
            .toEqual(['Newest', 'Middle']);

        const secondPage = await asUser(app, admin.token)
            .get('/admin/inventory/audit-history?page=2&limit=2');
        expect(secondPage.body.auditLogs.map((audit) => audit.reason)).toEqual(['Oldest']);

        const filtered = await asUser(app, admin.token)
            .get(`/admin/inventory/audit-history?medicineId=${medicine._id}`);
        expect(filtered.body.total).toBe(2);
        expect(filtered.body.auditLogs.every((audit) => (
            String(audit.medicineId) === medicine._id.toString()
        ))).toBe(true);

        const invalidPage = await asUser(app, admin.token)
            .get('/admin/inventory/audit-history?page=0');
        const invalidLimit = await asUser(app, admin.token)
            .get('/admin/inventory/audit-history?limit=101');
        const invalidMedicine = await asUser(app, admin.token)
            .get('/admin/inventory/audit-history?medicineId=not-an-object-id');
        expect(invalidPage.status).toBe(400);
        expect(invalidLimit.status).toBe(400);
        expect(invalidMedicine.status).toBe(400);
    });

    test('unknown commit result that eventually resolves to existing audit record returns original result', async () => {
        const admin = await createAdmin('inventory-resolve-admin@example.com');
        const medicine = await createMedicine({ onHand: 5, reservedStock: 0 });
        const originalStartSession = mongoose.connection.startSession.bind(mongoose.connection);
        const originalInsertMany = jest.spyOn(InventoryAuditLog, 'insertMany');
        let commitCalls = 0;

        jest.spyOn(mongoose.connection, 'startSession').mockImplementation(async () => {
            const session = await originalStartSession();
            const originalCommit = session.commitTransaction.bind(session);
            session.commitTransaction = async () => {
                commitCalls += 1;
                if (commitCalls <= 3) {
                    const error = new Error('simulated unknown commit result');
                    error.code = 251;
                    error.errorLabels = ['UnknownTransactionCommitResult'];
                    throw error;
                }
                return originalCommit();
            };
            return session;
        });

        const response = await asUser(app, admin.token)
            .patch(stockUrl(medicine))
            .send({ operation: 'adjust', delta: 3, reason: 'Commit resolve test' });

        expect(response.status).toBe(200);
        expect(commitCalls).toBe(4);
        expect(originalInsertMany).toHaveBeenCalledTimes(1);
        expect((await Medicine.findById(medicine._id).lean()).onHand).toBe(8);
        expect((await Medicine.findById(medicine._id).lean()).reservedStock).toBe(0);
        expect(await InventoryAuditLog.countDocuments({ medicineId: medicine._id })).toBe(1);
    });

    test('stock mutation is not applied twice after ambiguous commit', async () => {
        const admin = await createAdmin('inventory-double-apply-admin@example.com');
        const medicine = await createMedicine({ onHand: 10, reservedStock: 0 });

        const originalStartSession = mongoose.connection.startSession.bind(mongoose.connection);
        jest.spyOn(mongoose.connection, 'startSession').mockImplementation(async () => {
            const session = await originalStartSession();
            const originalCommit = session.commitTransaction.bind(session);
            let attempt = 0;
            session.commitTransaction = async () => {
                attempt += 1;
                if (attempt <= 4) {
                    const error = new Error('simulated unknown commit result');
                    error.code = 251;
                    error.errorLabels = ['UnknownTransactionCommitResult'];
                    throw error;
                }
                return originalCommit();
            };
            return session;
        });

        const response = await asUser(app, admin.token)
            .patch(stockUrl(medicine))
            .send({ operation: 'adjust', delta: 5, reason: 'Double apply test' });

        expect(response.status).toBe(503);
        expect((await Medicine.findById(medicine._id).lean()).onHand).toBe(10);
        expect((await Medicine.findById(medicine._id).lean()).reservedStock).toBe(0);
        expect(await InventoryAuditLog.countDocuments({ medicineId: medicine._id })).toBe(0);
    });

    test('unresolved unknown commit result still returns the expected 503', async () => {
        const admin = await createAdmin('inventory-503-admin@example.com');
        const medicine = await createMedicine({ onHand: 7, reservedStock: 0 });

        const originalStartSession = mongoose.connection.startSession.bind(mongoose.connection);
        jest.spyOn(mongoose.connection, 'startSession').mockImplementation(async () => {
            const session = await originalStartSession();
            const originalCommit = session.commitTransaction.bind(session);
            session.commitTransaction = async () => {
                const error = new Error('simulated unknown commit result');
                error.code = 251;
                error.errorLabels = ['UnknownTransactionCommitResult'];
                throw error;
            };
            return session;
        });

        const response = await asUser(app, admin.token)
            .patch(stockUrl(medicine))
            .send({ operation: 'adjust', delta: 2, reason: 'Unresolved test' });

        expect(response.status).toBe(503);
        expect(response.body.code).toBe('commit-unknown');
        expect((await Medicine.findById(medicine._id).lean()).onHand).toBe(7);
        expect((await Medicine.findById(medicine._id).lean()).reservedStock).toBe(0);
        expect(await InventoryAuditLog.countDocuments({ medicineId: medicine._id })).toBe(0);
    });

    test('subsequent retry with same idempotency key safely resolves if audit becomes available', async () => {
        const admin = await createAdmin('inventory-retry-admin@example.com');
        const medicine = await createMedicine({ onHand: 4, reservedStock: 0 });

        const originalStartSession = mongoose.connection.startSession.bind(mongoose.connection);
        const originalInsertMany = jest.spyOn(InventoryAuditLog, 'insertMany');
        let commitCalls = 0;

        jest.spyOn(mongoose.connection, 'startSession').mockImplementation(async () => {
            const session = await originalStartSession();
            const originalCommit = session.commitTransaction.bind(session);
            session.commitTransaction = async () => {
                commitCalls += 1;
                if (commitCalls <= 4) {
                    const error = new Error('simulated unknown commit result');
                    error.code = 251;
                    error.errorLabels = ['UnknownTransactionCommitResult'];
                    throw error;
                }
                return originalCommit();
            };
            return session;
        });

        let response = await asUser(app, admin.token)
            .patch(stockUrl(medicine))
            .send({ operation: 'adjust', delta: 2, reason: 'Retry test step 1' });

        expect(response.status).toBe(503);
        expect(commitCalls).toBe(4);
        expect(originalInsertMany).not.toHaveBeenCalled();

        response = await asUser(app, admin.token)
            .patch(stockUrl(medicine))
            .send({ operation: 'adjust', delta: 2, reason: 'Retry test step 2' });

        expect(response.status).toBe(200);
        expect((await Medicine.findById(medicine._id).lean()).onHand).toBe(6);
        expect((await Medicine.findById(medicine._id).lean()).reservedStock).toBe(0);
        expect(originalInsertMany).toHaveBeenCalledTimes(1);
        expect(await InventoryAuditLog.countDocuments({ medicineId: medicine._id })).toBe(1);
    });

    test('existing payload fingerprint and idempotency conflict protections remain intact', async () => {
        const admin = await createAdmin('inventory-fp-admin@example.com');
        const medicine = await createMedicine({ onHand: 8, reservedStock: 0 });

        const firstResponse = await asUser(app, admin.token)
            .patch(stockUrl(medicine))
            .send({ operation: 'adjust', delta: 3, reason: 'First adjustment' });

        expect(firstResponse.status).toBe(200);
        expect((await Medicine.findById(medicine._id).lean()).onHand).toBe(11);

        const secondResponse = await asUser(app, admin.token)
            .patch(stockUrl(medicine))
            .send({ operation: 'adjust', delta: 5, reason: 'Different delta, same key' });

        expect(secondResponse.status).toBe(409);
        expect(secondResponse.body.code).toBe('stock/idempotency-conflict');

        expect((await Medicine.findById(medicine._id).lean()).onHand).toBe(11);

        const thirdResponse = await asUser(app, admin.token)
            .patch(stockUrl(medicine))
            .send({ operation: 'adjust', delta: 3, reason: 'Same as first, same key' });

        expect(thirdResponse.status).toBe(200);
        expect((await Medicine.findById(medicine._id).lean()).onHand).toBe(11);

        expect(await InventoryAuditLog.countDocuments({ medicineId: medicine._id })).toBe(2);
    });
});


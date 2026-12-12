const app = require('../index');
const {
    Medicine,
    InventoryAuditLog,
    Order,
    Cart,
} = require('../models');
const { createPatient, asUser } = require('./helpers');
const {
    MIGRATION_ACTION,
    MIGRATION_REASON,
    applyMedicineMigration,
    inspectMedicines,
    migrateMedicineQuantities,
} = require('../scripts/migrateMedicineQuantity');

/**
 * Inserts a raw medicine document. The raw collection is used because
 * `quantity` is intentionally not part of the Mongoose schema.
 */
const insertMedicine = async (overrides = {}) => {
    const result = await Medicine.collection.insertOne({
        medicine_name: 'Migration Medicine',
        price: 10,
        ...overrides,
    });
    return result.insertedId;
};

const rawMedicine = async (id) => Medicine.collection.findOne({ _id: id });

describe('MediMart 2.0 - medicine quantity migration', () => {
    afterEach(() => {
        jest.restoreAllMocks();
    });

    test('backfills onHand from quantity when onHand is null', async () => {
        const id = await insertMedicine({
            quantity: 160,
            onHand: null,
            reservedStock: 0,
        });

        const report = await migrateMedicineQuantities({ apply: true });

        expect(report.eligible).toBe(1);
        expect(report.migrated).toBe(1);
        const stored = await rawMedicine(id);
        expect(stored.onHand).toBe(160);
        expect(stored.reservedStock).toBe(0);
        expect(stored.quantity).toBe(160);

        const audit = await InventoryAuditLog.findOne({ medicineId: id }).lean();
        expect(audit).toMatchObject({
            action: MIGRATION_ACTION,
            reason: MIGRATION_REASON,
            previousOnHand: null,
            previousReserved: 0,
            newOnHand: 160,
            newReserved: 0,
            quantityDelta: 0,
            actorRole: 'System',
        });
    });

    test('backfills a missing onHand and accepts zero as valid quantity', async () => {
        const id = await insertMedicine({
            quantity: 0,
            reservedStock: 0,
        });

        const report = await migrateMedicineQuantities({ apply: true });

        expect(report.eligible).toBe(1);
        expect(report.migrated).toBe(1);
        const stored = await rawMedicine(id);
        expect(stored.onHand).toBe(0);
        expect(stored.quantity).toBe(0);
        expect(stored.reservedStock).toBe(0);

        const audit = await InventoryAuditLog.findOne({ medicineId: id }).lean();
        expect(audit.previousOnHand).toBeNull();
        expect(audit.newOnHand).toBe(0);
    });

    test('preserves an existing reservation while backfilling onHand', async () => {
        const id = await insertMedicine({
            quantity: 160,
            onHand: null,
            reservedStock: 20,
        });

        await migrateMedicineQuantities({ apply: true });

        const stored = await rawMedicine(id);
        expect(stored.onHand).toBe(160);
        expect(stored.reservedStock).toBe(20);
        expect(stored.quantity).toBe(160);

        const audit = await InventoryAuditLog.findOne({ medicineId: id }).lean();
        expect(audit.previousReserved).toBe(20);
        expect(audit.newReserved).toBe(20);
        expect(audit.quantityDelta).toBe(0);
    });

    test('does not write a medicine whose onHand already equals quantity', async () => {
        const id = await insertMedicine({
            quantity: 160,
            onHand: 160,
            reservedStock: 0,
        });
        const updateSpy = jest.spyOn(Medicine.collection, 'updateOne');
        const auditSpy = jest.spyOn(InventoryAuditLog, 'insertMany');

        const report = await migrateMedicineQuantities({ apply: true });

        expect(report.alreadyConsistent).toBe(1);
        expect(report.migrated).toBe(0);
        expect(updateSpy).not.toHaveBeenCalled();
        expect(auditSpy).not.toHaveBeenCalled();
        expect((await rawMedicine(id)).onHand).toBe(160);
    });

    test('reports a conflict and never overwrites a different onHand', async () => {
        const id = await insertMedicine({
            quantity: 160,
            onHand: 150,
            reservedStock: 0,
        });
        const updateSpy = jest.spyOn(Medicine.collection, 'updateOne');
        const auditSpy = jest.spyOn(InventoryAuditLog, 'insertMany');

        const report = await migrateMedicineQuantities({ apply: true });

        expect(report.conflicts).toBe(1);
        expect(report.migrated).toBe(0);
        expect(updateSpy).not.toHaveBeenCalled();
        expect(auditSpy).not.toHaveBeenCalled();
        expect((await rawMedicine(id)).onHand).toBe(150);
    });

    test('skips a medicine with missing quantity', async () => {
        const id = await insertMedicine({ onHand: null, reservedStock: 0 });

        const report = await migrateMedicineQuantities({ apply: true });

        expect(report.skippedMissingQuantity).toBe(1);
        expect(report.migrated).toBe(0);
        expect((await rawMedicine(id)).onHand).toBeNull();
        expect(await InventoryAuditLog.countDocuments()).toBe(0);
    });

    test('skips a medicine with null quantity', async () => {
        const id = await insertMedicine({
            quantity: null,
            onHand: null,
            reservedStock: 0,
        });

        const report = await migrateMedicineQuantities({ apply: true });

        expect(report.skippedNullQuantity).toBe(1);
        expect(report.migrated).toBe(0);
        expect((await rawMedicine(id)).onHand).toBeNull();
        expect(await InventoryAuditLog.countDocuments()).toBe(0);
    });

    test('skips negative, decimal and non-numeric quantities', async () => {
        const invalidQuantities = [-1, 12.5, '160'];
        const ids = [];
        for (let index = 0; index < invalidQuantities.length; index += 1) {
            // eslint-disable-next-line no-await-in-loop
            ids.push(await insertMedicine({
                quantity: invalidQuantities[index],
                onHand: null,
                reservedStock: 0,
            }));
        }

        const report = await migrateMedicineQuantities({ apply: true });

        expect(report.skippedInvalidQuantity).toBe(3);
        expect(report.migrated).toBe(0);
        for (let index = 0; index < ids.length; index += 1) {
            // eslint-disable-next-line no-await-in-loop
            expect((await rawMedicine(ids[index])).onHand).toBeNull();
        }
        expect(await InventoryAuditLog.countDocuments()).toBe(0);
    });

    test('reports missing reservedStock as zero without creating the field', async () => {
        const id = await insertMedicine({
            quantity: 160,
            onHand: null,
        });

        await migrateMedicineQuantities({ apply: true });

        const stored = await rawMedicine(id);
        expect(stored.onHand).toBe(160);
        expect(Object.prototype.hasOwnProperty.call(stored, 'reservedStock')).toBe(false);

        const audit = await InventoryAuditLog.findOne({ medicineId: id }).lean();
        expect(audit.previousReserved).toBe(0);
        expect(audit.newReserved).toBe(0);
    });

    test('dry-run performs no stock write and creates no audit record', async () => {
        const id = await insertMedicine({
            quantity: 160,
            onHand: null,
            reservedStock: 0,
        });
        const updateSpy = jest.spyOn(Medicine.collection, 'updateOne');
        const auditSpy = jest.spyOn(InventoryAuditLog, 'insertMany');

        const report = await migrateMedicineQuantities();

        expect(report.mode).toBe('dry-run');
        expect(report.eligible).toBe(1);
        expect(report.migrated).toBe(0);
        expect(updateSpy).not.toHaveBeenCalled();
        expect(auditSpy).not.toHaveBeenCalled();
        expect((await rawMedicine(id)).onHand).toBeNull();
        expect(await InventoryAuditLog.countDocuments()).toBe(0);
    });

    test('apply mode writes stock and its audit entry in one transaction', async () => {
        const id = await insertMedicine({
            quantity: 160,
            onHand: null,
            reservedStock: 0,
        });
        const updateSpy = jest.spyOn(Medicine.collection, 'updateOne');
        const auditSpy = jest.spyOn(InventoryAuditLog, 'insertMany');

        await migrateMedicineQuantities({ apply: true });

        expect(updateSpy).toHaveBeenCalledTimes(1);
        expect(auditSpy).toHaveBeenCalledTimes(1);
        expect(updateSpy.mock.calls[0][2].session).toBeDefined();
        expect(auditSpy.mock.calls[0][1].session).toBe(updateSpy.mock.calls[0][2].session);
        expect((await rawMedicine(id)).onHand).toBe(160);
        expect(await InventoryAuditLog.countDocuments({ medicineId: id })).toBe(1);
    });

    test('rolls back the stock update when the audit transaction fails', async () => {
        const id = await insertMedicine({
            quantity: 160,
            onHand: null,
            reservedStock: 0,
        });
        jest.spyOn(InventoryAuditLog, 'insertMany').mockRejectedValueOnce(
            new Error('simulated audit failure')
        );

        await expect(migrateMedicineQuantities({ apply: true })).rejects.toThrow(
            'simulated audit failure'
        );

        expect((await rawMedicine(id)).onHand).toBeNull();
        expect(await InventoryAuditLog.countDocuments()).toBe(0);
    });

    test('skips a document modified between inspection and update', async () => {
        const id = await insertMedicine({
            quantity: 160,
            onHand: null,
            reservedStock: 0,
        });
        const inspection = await inspectMedicines();
        const eligible = inspection.records.find((record) => String(record._id) === String(id));

        // Simulate a concurrent reservation after the migration inspected the
        // document. The guard must notice the changed reservedStock.
        await Medicine.collection.updateOne(
            { _id: id },
            { $set: { reservedStock: 2 } }
        );

        const result = await applyMedicineMigration(eligible);

        expect(result.status).toBe('conflict');
        const stored = await rawMedicine(id);
        expect(stored.onHand).toBeNull();
        expect(stored.reservedStock).toBe(2);
        expect(await InventoryAuditLog.countDocuments()).toBe(0);
    });

    test('re-running after migration creates no duplicate audit entry', async () => {
        const id = await insertMedicine({
            quantity: 160,
            onHand: null,
            reservedStock: 0,
        });

        const first = await migrateMedicineQuantities({ apply: true });
        const second = await migrateMedicineQuantities({ apply: true });

        expect(first.migrated).toBe(1);
        expect(second.eligible).toBe(0);
        expect(second.alreadyConsistent).toBe(1);
        expect(second.migrated).toBe(0);
        expect((await rawMedicine(id)).onHand).toBe(160);
        expect(await InventoryAuditLog.countDocuments({ medicineId: id })).toBe(1);
    });

    test('leaves existing orders, reservation snapshots and carts unchanged', async () => {
        const medicineId = await insertMedicine({
            quantity: 160,
            onHand: null,
            reservedStock: 20,
        });
        const order = await Order.create({
            email: 'existing@example.com',
            name: 'Existing Buyer',
            phoneNumber: '0',
            address: 'Existing Address',
            items: [{
                productId: String(medicineId),
                medicineName: 'Migration Medicine',
                quantity: 2,
                price: 10,
            }],
            total_price: 20,
            status: 'Pending',
            paymentMethod: 'cod',
            paymentStatus: 'pending',
            fulfillmentStatus: 'pending',
            reservationStatus: 'held',
            reservedItems: [{
                productId: String(medicineId),
                quantity: 2,
                unitPriceCents: 1000,
            }],
        });
        const cart = await Cart.create({
            email: 'existing@example.com',
            items: [{
                productId: String(medicineId),
                medicineName: 'Migration Medicine',
                price: 10,
                quantity: 1,
            }],
        });
        const orderBefore = order.toObject();
        const cartBefore = cart.toObject();

        await migrateMedicineQuantities({ apply: true });

        expect((await Order.findById(order._id).lean())).toEqual(orderBefore);
        expect((await Cart.findById(cart._id).lean())).toEqual(cartBefore);
        expect((await rawMedicine(medicineId)).reservedStock).toBe(20);
    });

    test('a migrated medicine can be reserved through checkout', async () => {
        const { user, token } = await createPatient();
        const medicineId = await insertMedicine({
            medicine_name: 'Checkout Medicine',
            quantity: 160,
            onHand: null,
            reservedStock: 20,
        });
        await migrateMedicineQuantities({ apply: true });

        const cartResponse = await asUser(app, token).post('/cart').send({
            productId: String(medicineId),
            medicineName: 'Checkout Medicine',
            price: 10,
            quantity: 3,
        });
        expect(cartResponse.status).toBe(200);

        const orderResponse = await asUser(app, token).post('/orders').send({
            email: user.email,
            name: 'Checkout Buyer',
            phoneNumber: '+15550104242',
            address: '1 Example Street',
        });

        expect(orderResponse.status).toBe(201);
        const stored = await rawMedicine(medicineId);
        expect(stored.onHand).toBe(157);
        expect(stored.reservedStock).toBe(23);
        expect(stored.quantity).toBe(160);

        const order = await Order.findById(orderResponse.body.orderId).lean();
        expect(order.reservationStatus).toBe('held');
        expect(order.reservedItems).toEqual([{
            productId: String(medicineId),
            quantity: 3,
            unitPriceCents: 1000,
        }]);
    });
});

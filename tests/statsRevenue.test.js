jest.mock('stripe', () => require('./mocks/stripe'));

const app = require('../index');
const { Order, Appointment } = require('../models');
const { createAdmin, asUser } = require('./helpers');

/**
 * Creates the smallest valid canonical medicine order for a revenue fixture.
 */
const createOrder = (overrides = {}) => Order.create({
    email: 'buyer@example.com',
    name: 'Buyer',
    phoneNumber: '+15550104242',
    address: '1 Example Street',
    items: [{
        productId: 'medicine-1',
        medicineName: 'Paracetamol',
        quantity: 1,
        price: 12.34,
    }],
    total_price: 12.34,
    status: 'Pending',
    order_date: new Date(),
    paymentMethod: 'stripe',
    paymentStatus: 'paid',
    fulfillmentStatus: 'confirmed',
    currency: 'usd',
    totalAmountCents: 1234,
    ...overrides,
});

/**
 * Creates the smallest valid canonical appointment for a revenue fixture.
 */
const createAppointment = (overrides = {}) => Appointment.create({
    userEmail: 'patient@example.com',
    date: new Date('2026-03-01T09:00:00.000Z'),
    time: '09:00',
    status: 'Pending',
    appointmentStatus: 'Confirmed',
    paymentStatus: 'paid',
    paymentMethod: 'stripe',
    currency: 'usd',
    totalAmountCents: 5000,
    ...overrides,
});

describe('GET /stats/revenue', () => {
    test('reports Stripe-paid medicine and paid appointment revenue separately', async () => {
        const admin = await createAdmin();
        await createOrder({ totalAmountCents: 1234 });
        await createAppointment({ totalAmountCents: 5050 });

        const response = await asUser(app, admin.token).get('/stats/revenue');

        expect(response.status).toBe(200);
        expect(response.body.medicineRevenue).toEqual({
            paidRevenue: 12.34,
            pendingCODCollection: 0,
        });
        expect(response.body.appointmentRevenue).toEqual({ paidRevenue: 50.5 });
        expect(response.body.totalRevenue).toBe(62.84);
    });

    test('counts COD revenue once only after an administrator marks it paid', async () => {
        const admin = await createAdmin();
        const order = await createOrder({
            paymentMethod: 'cod',
            paymentStatus: 'pending',
            fulfillmentStatus: 'pending',
            totalAmountCents: 1500,
        });

        const beforeCollection = await asUser(app, admin.token).get('/stats/revenue');
        expect(beforeCollection.status).toBe(200);
        expect(beforeCollection.body.medicineRevenue).toEqual({
            paidRevenue: 0,
            pendingCODCollection: 15,
        });
        expect(beforeCollection.body.totalRevenue).toBe(0);

        const markedPaid = await asUser(app, admin.token)
            .post(`/orders/${order._id}/mark-cod-paid`).send({});
        expect(markedPaid.status).toBe(200);

        // A second collection attempt is refused and cannot double-count it.
        const markedAgain = await asUser(app, admin.token)
            .post(`/orders/${order._id}/mark-cod-paid`).send({});
        expect(markedAgain.status).toBe(409);

        const afterCollection = await asUser(app, admin.token).get('/stats/revenue');
        expect(afterCollection.status).toBe(200);
        expect(afterCollection.body.medicineRevenue).toEqual({
            paidRevenue: 15,
            pendingCODCollection: 0,
        });
        expect(afterCollection.body.totalRevenue).toBe(15);
    });

    test('excludes unpaid, refunded and cancelled records from collected revenue', async () => {
        const admin = await createAdmin();
        await createAppointment({
            appointmentStatus: 'Reserved',
            paymentStatus: 'pending',
            totalAmountCents: 7000,
        });
        await createAppointment({
            appointmentStatus: 'Cancelled',
            paymentStatus: 'failed',
            totalAmountCents: 9000,
        });
        await createAppointment({
            appointmentStatus: 'Confirmed',
            paymentStatus: 'refunded',
            totalAmountCents: 11000,
        });
        await createOrder({
            paymentMethod: 'cod',
            paymentStatus: 'pending',
            fulfillmentStatus: 'pending',
            totalAmountCents: 2500,
        });
        await createOrder({
            paymentMethod: 'cod',
            paymentStatus: 'pending',
            fulfillmentStatus: 'cancelled',
            totalAmountCents: 2600,
        });
        await createOrder({
            paymentStatus: 'refunded',
            totalAmountCents: 12000,
        });
        await createOrder({
            paymentStatus: 'refund_pending',
            totalAmountCents: 13000,
        });
        await createOrder({
            paymentStatus: 'failed',
            totalAmountCents: 14000,
        });

        const response = await asUser(app, admin.token).get('/stats/revenue');

        expect(response.status).toBe(200);
        expect(response.body.appointmentRevenue.paidRevenue).toBe(0);
        expect(response.body.medicineRevenue).toEqual({
            paidRevenue: 0,
            pendingCODCollection: 25,
        });
        expect(response.body.totalRevenue).toBe(0);
    });

    test('keeps the legacy revenue and total-sales fields compatible', async () => {
        const admin = await createAdmin();
        await createOrder({ totalAmountCents: 1250 });

        // A true legacy row has no canonical payment fields. It keeps its old
        // total-sales meaning, but the legacy status is not proof of payment.
        await Order.collection.insertOne({
            email: 'legacy@example.com',
            name: 'Legacy Buyer',
            phoneNumber: '000',
            address: 'Legacy Street',
            items: [{
                productId: 'legacy-medicine',
                medicineName: 'Legacy Medicine',
                quantity: 1,
                price: 3,
            }],
            total_price: 3,
            status: 'Paid',
            order_date: new Date(),
        });

        const revenue = await asUser(app, admin.token).get('/stats/revenue');
        expect(revenue.status).toBe(200);
        expect(revenue.body).toHaveProperty('revenue', 12.5);
        expect(revenue.body.revenue).toBe(revenue.body.totalRevenue);

        // The existing medicine-sales metric keeps its legacy meaning.
        const sales = await asUser(app, admin.token).get('/stats/total-sales');
        expect(sales.status).toBe(200);
        expect(sales.body.totalSales).toBe(1);
    });
});

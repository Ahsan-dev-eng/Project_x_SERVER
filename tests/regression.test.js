jest.mock('stripe', () => require('./mocks/stripe'));

const app = require('../index');
const Stripe = require('stripe');
const { User, Doctor, Medicine } = require('../models');
const { createPatient, createAdmin, anon, asUser } = require('./helpers');

/**
 * Regression checks for the routes that existed before Module 2.
 * They must keep behaving exactly as they did.
 */
describe('Regression - existing routes', () => {
    test('the public catalogue routes still answer 200', async () => {
        const routes = [
            '/medicine_info',
            '/medicine_info?search=para&page=1&limit=5',
            '/doctor_info',
            '/reviews',
            '/categories',
        ];
        for (const url of routes) {
            const response = await anon(app).get(url);
            expect(response.status).toBe(200);
        }
    });

    /**
     * The medicine catalogue CATEGORY filter.
     *
     * `GET /medicine_info` is PUBLIC, so a guest and an authenticated visitor
     * reach the SAME filtering logic. One set of tests therefore covers both
     * states - there is no duplicate authenticated suite.
     */
    describe('the medicine catalogue category filter', () => {
        // The shared fixture. `tests/setup.js` empties every collection after
        // each test, so the medicines are re-created before each one of them.
        beforeEach(async () => {
            await Medicine.create({ medicine_name: 'Cat Pain A', price: 10, category: 'Pain Relief' });
            await Medicine.create({ medicine_name: 'Cat Pain B', price: 20, category: 'Pain Relief' });
            await Medicine.create({ medicine_name: 'Cat Extra', price: 30, category: 'Pain Relief Extra' });
            await Medicine.create({ medicine_name: 'Cat Rx', price: 40, category: 'Pain Relief (Rx)' });
        });

        test('matches the exact category with any casing', async () => {
            for (const requested of ['Pain Relief', 'pain relief', 'PAIN RELIEF']) {
                const response = await anon(app)
                    .get(`/medicine_info?category=${encodeURIComponent(requested)}`);
                expect(response.status).toBe(200);
                expect(response.body.total).toBe(2);
                expect(response.body.medicines.map((m) => m.medicine_name).sort())
                    .toEqual(['Cat Pain A', 'Cat Pain B']);
            }
        });

        test('does not match a partial category name', async () => {
            // "Pain" is only the START of "Pain Relief" - it must not match it.
            const partial = await anon(app).get('/medicine_info?category=Pain');
            expect(partial.status).toBe(200);
            expect(partial.body.total).toBe(0);
            expect(partial.body.medicines).toEqual([]);

            // "Pain Relief" is only the START of "Pain Relief Extra" - it must
            // not match that one either.
            const exact = await anon(app).get('/medicine_info?category=Pain%20Relief');
            expect(exact.status).toBe(200);
            expect(exact.body.total).toBe(2);
            expect(exact.body.medicines.map((m) => m.medicine_name).sort())
                .toEqual(['Cat Pain A', 'Cat Pain B']);
        });

        test('treats a category with regex metacharacters as a literal name', async () => {
            // An unescaped "(Rx)" would be an invalid pattern, so the route
            // would answer 500 instead of the one matching medicine.
            const response = await anon(app)
                .get(`/medicine_info?category=${encodeURIComponent('Pain Relief (Rx)')}`);
            expect(response.status).toBe(200);
            expect(response.body.total).toBe(1);
            expect(response.body.medicines[0].medicine_name).toBe('Cat Rx');
        });

        test('an omitted or empty category still returns every medicine', async () => {
            const omitted = await anon(app).get('/medicine_info');
            expect(omitted.status).toBe(200);
            expect(omitted.body.total).toBe(4);

            const empty = await anon(app).get('/medicine_info?category=');
            expect(empty.status).toBe(200);
            expect(empty.body.total).toBe(4);
        });
    });

    test('the doctor catalogue still returns the { doctors } envelope', async () => {
        await Doctor.create({
            name: 'Dr Catalogue', specializations: 'General Medicine', consultation_fee: 100,
        });

        const response = await anon(app).get('/doctor_info');
        expect(response.status).toBe(200);
        expect(Array.isArray(response.body.doctors)).toBe(true);
        expect(response.body.doctors.length).toBeGreaterThan(0);
        expect(response.body.total).toBeGreaterThan(0);
        expect(response.body).toHaveProperty('page');
        expect(response.body).toHaveProperty('pages');
    });

    test('the doctor catalogue exposes the specialization aliases', async () => {
        const created = await Doctor.create({
            name: 'Dr Alias', specializations: 'Internal Medicine', consultation_fee: 100,
        });

        const listResponse = await anon(app).get('/doctor_info');
        const listed = listResponse.body.doctors.find((d) => d._id === created._id.toString());
        expect(listed.specializations).toBe('Internal Medicine');
        expect(listed.specialization).toBe('Internal Medicine');
        expect(listed.specialty).toBe('Internal Medicine');

        const byIdResponse = await anon(app).get(`/doctor_info/${created._id}`);
        expect(byIdResponse.body.specialization).toBe('Internal Medicine');
    });

    test('protected routes still answer 401 without a token', async () => {
        const routes = [
            ['get', '/users/me'],
            ['get', '/cart'],
            ['get', '/orders'],
            ['get', '/appointments'],
            ['get', '/stats/revenue'],
        ];
        for (const [method, url] of routes) {
            const response = await anon(app)[method](url);
            expect(response.status).toBe(401);
        }
    });

    test('admin-only routes still answer 403 for a normal user', async () => {
        const { token } = await createPatient();
        const routes = [
            ['get', '/orders'],
            ['get', '/stats/revenue'],
            ['get', '/appointments'],
            ['post', '/medicine_info'],
            ['put', '/users/admin'],
        ];
        for (const [method, url] of routes) {
            const response = await asUser(app, token)[method](url);
            expect(response.status).toBe(403);
        }
    });

    test('admin-only routes still answer 200 for an admin', async () => {
        const { token } = await createAdmin();
        const routes = [
            ['get', '/orders'],
            ['get', '/stats/revenue'],
            ['get', '/appointments'],
        ];
        for (const [method, url] of routes) {
            const response = await asUser(app, token)[method](url);
            expect(response.status).toBe(200);
        }
    });

    test('GET /users/me still resolves the role from the database', async () => {
        const { token } = await createAdmin();
        const response = await asUser(app, token).get('/users/me');
        expect(response.status).toBe(200);
        expect(response.body.role).toBe('Admin');
    });

    test('PUT /users/admin still promotes a user', async () => {
        const admin = await createAdmin();
        const patient = await createPatient('promote@example.com', 'Promote');

        const response = await asUser(app, admin.token)
            .put('/users/admin')
            .send({ email: 'promote@example.com' });

        expect(response.status).toBe(200);
        const updated = await User.findById(patient.user._id).lean();
        expect(updated.role).toBe('Admin');
    });

    test('validation failures still answer 400 with a clean error body', async () => {
        const response = await anon(app).post('/reviews')
            .send({ name: 'A', email: 'not-an-email', feedback: 'short', rating: 9 });

        expect(response.status).toBe(400);
        expect(typeof response.body.error).toBe('string');
    });

    test('an unmatched route still answers 404 with a clean error body', async () => {
        const response = await anon(app).get('/definitely-not-a-real-route');
        expect(response.status).toBe(404);
        expect(typeof response.body.error).toBe('string');
    });

    test('the cart and order routes still work for their owner', async () => {
        const { user, token } = await createPatient();

        // MediMart 2.0 (Phase 5): the order is built from the AUTHENTICATED
        // customer's cart and every price comes from the catalogue, so the
        // medicine has to exist with a verified stock quantity.
        const medicine = await Medicine.create({
            medicine_name: 'Paracetamol',
            price: 10,
            onHand: 10,
        });

        const cartResponse = await asUser(app, token).post('/cart').send({
            productId: medicine._id.toString(), medicineName: 'Paracetamol', price: 10,
        });
        expect(cartResponse.status).toBe(200);

        const cartGet = await asUser(app, token).get('/cart');
        expect(cartGet.status).toBe(200);

        const orderResponse = await asUser(app, token).post('/orders').send({
            email: user.email,
            name: user.name,
            phoneNumber: '+15550104242',
            address: '1 Example Street',
            items: [{ productId: medicine._id.toString(), medicineName: 'Paracetamol', quantity: 1, price: 10 }],
            total_price: 10,
        });
        expect(orderResponse.status).toBe(201);
        expect(orderResponse.body.paymentMethod).toBe('cod');
        expect(orderResponse.body.totalAmountCents).toBe(1000);
    });

    test('the appointment routes still work for their owner', async () => {
        const { user, token } = await createPatient();
        // Phase 5: a booking always goes through Stripe, so the doctor has to
        // be APPROVED and needs a weekly schedule. The Stripe SDK is mocked,
        // so no test ever reaches the Stripe network.
        const doctor = await Doctor.create({
            name: 'Dr Booking', consultation_fee: 100,
            verificationStatus: 'approved',
            verifiedAt: new Date(),
            timeZone: 'UTC',
            weeklyWorkingHours: [
                { day: 'Monday', start: '09:00', end: '17:00' },
                { day: 'Tuesday', start: '09:00', end: '17:00' },
                { day: 'Wednesday', start: '09:00', end: '17:00' },
                { day: 'Thursday', start: '09:00', end: '17:00' },
                { day: 'Friday', start: '09:00', end: '17:00' },
                { day: 'Saturday', start: '09:00', end: '17:00' },
                { day: 'Sunday', start: '09:00', end: '17:00' },
            ],
        });

        const originalEnv = { ...process.env };
        process.env.STRIPE_SECRET_KEY = 'sk_test_regression_dummy_key';
        process.env.STRIPE_WEBHOOK_SECRET = 'whsec_test_regression_dummy_secret';
        process.env.STRIPE_SUCCESS_URL = 'https://app.test/appointments/success';
        process.env.STRIPE_CANCEL_URL = 'https://app.test/appointments/cancel';
    // The Checkout redirect URLs are PER BUSINESS TYPE. An appointment uses the
    // APPOINTMENT pair, so it can never be sent back to the medicine order
    // return route.
    process.env.STRIPE_APPOINTMENT_SUCCESS_URL = 'https://app.test/appointments/success';
    process.env.STRIPE_APPOINTMENT_CANCEL_URL = 'https://app.test/appointments/cancel';

        require('../services/stripeClient').resetStripeClient();
        Stripe.reset();
        Stripe.__sessions.create.mockImplementation(async (params) => ({
            id: 'cs_test_regression_session',
            url: 'https://checkout.stripe.com/c/pay/cs_test_regression_session',
            payment_intent: 'pi_test_regression',
            payment_status: 'paid',
            status: 'complete',
            amount_total: 10000,
            currency: 'usd',
            metadata: params.metadata,
        }));

        const createResponse = await asUser(app, token).post('/appointments').send({
            doctorId: doctor._id.toString(),
            userEmail: user.email,
            date: '2026-12-08',
            time: '10:00',
            idempotencyKey: 'regression-booking-0001',
        });

        process.env = { ...originalEnv };
        require('../services/stripeClient').resetStripeClient();

        expect(createResponse.status).toBe(201);
        // The booking is a RESERVED appointment with a PENDING payment. It is
        // only confirmed by a verified Stripe webhook.
        expect(createResponse.body.appointmentStatus).toBe('Reserved');
        expect(createResponse.body.paymentStatus).toBe('pending');

        const listResponse = await asUser(app, token).get(`/appointments/${user.email}`);
        expect(listResponse.status).toBe(200);
        expect(listResponse.body.length).toBe(1);
    });

    test('the doctor availability route still answers 200', async () => {
        const doctor = await Doctor.create({
            name: 'Dr Availability', consultation_fee: 100,
        });
        const response = await anon(app).get(`/doctors/${doctor._id}/availability`);
        expect(response.status).toBe(200);
        expect(Array.isArray(response.body.availability)).toBe(true);
    });
});
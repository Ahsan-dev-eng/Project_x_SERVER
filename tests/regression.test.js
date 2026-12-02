const app = require('../index');
const { User, Doctor } = require('../models');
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

        const cartResponse = await asUser(app, token).post('/cart').send({
            productId: 'p1', medicineName: 'Paracetamol', price: 10,
        });
        expect(cartResponse.status).toBe(200);

        const cartGet = await asUser(app, token).get('/cart');
        expect(cartGet.status).toBe(200);

        const orderResponse = await asUser(app, token).post('/orders').send({
            email: user.email,
            name: user.name,
            phoneNumber: '+15550104242',
            address: '1 Example Street',
            items: [{ productId: 'p1', medicineName: 'Paracetamol', quantity: 1, price: 10 }],
            total_price: 10,
        });
        expect(orderResponse.status).toBe(200);
    });

    test('the appointment routes still work for their owner', async () => {
        const { user, token } = await createPatient();
        const doctor = await Doctor.create({
            name: 'Dr Booking', consultation_fee: 100,
        });

        const createResponse = await asUser(app, token).post('/appointments').send({
            doctorId: doctor._id.toString(),
            userEmail: user.email,
            date: '2026-12-08',
            time: '10:00',
        });
        expect(createResponse.status).toBe(200);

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
jest.mock('stripe', () => require('./mocks/stripe'));
jest.mock('@google/generative-ai', () => require('./mocks/googleGenerativeAI'));

const app = require('../index');
const Stripe = require('stripe');
const {
    User, Doctor, Medicine, Order, Appointment, Cart,
} = require('../models');
const {
    createPatient, createAdmin, createDoctor, createApplication,
    seedPatientRecords, asUser, anon, tokenFor, validPdfBuffer,
} = require('./helpers');
const { createPhase5Indexes } = require('../models/phase5Indexes');

/**
 * MEDI MART 2.0 - BACKEND B3: PATIENT API ROLE ISOLATION
 * ------------------------------------------------------
 * These tests pin the `requirePatient` authorization guard:
 *
 *   - an account whose MongoDB `usersInfo.role` is exactly 'User' may use the
 *     PATIENT self-service endpoints,
 *   - a 'Doctor' and an 'Admin' may NOT,
 *   - a doctor APPLICANT that still holds the 'User' role KEEPS the ordinary
 *     User permissions, because only an approval promotes the account,
 *   - the Admin management endpoints, the owner-or-admin resource access and
 *     the MediBot (B2) authorization are all untouched.
 *
 * The suite runs against the in-memory MongoDB replica set, so it never
 * touches the production database.
 */

const TEST_SECRET_KEY = 'sk_test_isolation_dummy_key';
const TEST_WEBHOOK_SECRET = 'whsec_test_isolation_dummy_secret';
const TEST_SUCCESS_URL = 'https://app.test/appointments/success';
const TEST_CANCEL_URL = 'https://app.test/appointments/cancel';

/** Every weekday, so a configuration always covers the whole week. */
const EVERY_DAY = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];

/** A working week of 09:00-17:00 with a 60 minute slot. */
const standardWeek = EVERY_DAY.map((day) => ({ day, start: '09:00', end: '17:00' }));

let bookingDoctorCounter = 0;

/**
 * Creates a doctor account with a linked, APPROVED catalogue profile that
 * also has a working week, so the profile is genuinely bookable.
 */
const createBookingDoctor = async () => {
    bookingDoctorCounter += 1;
    const account = await User.create({
        email: `isolation-booking-doctor-${bookingDoctorCounter}@example.com`,
        name: `Dr Booking ${bookingDoctorCounter}`,
        role: 'Doctor',
    });
    const profile = await Doctor.create({
        name: `Dr Booking ${bookingDoctorCounter}`,
        specializations: 'General Medicine',
        consultation_fee: 100,
        userId: account._id,
        verificationStatus: 'approved',
        verifiedAt: new Date(),
        timeZone: 'UTC',
        weeklyWorkingHours: standardWeek,
    });
    return { user: account, profile, token: tokenFor(account) };
};

/** Creates a medicine with a verified stock quantity. */
const createMedicine = async (overrides = {}) => Medicine.create({
    medicine_name: 'Isolation Medicine',
    price: 10,
    onHand: 25,
    reservedStock: 0,
    ...overrides,
});

/** Puts a medicine into the authenticated customer's cart. */
const addToCart = async (token, medicine, quantity = 1) => {
    const response = await asUser(app, token).post('/cart').send({
        productId: medicine._id.toString(),
        medicineName: medicine.medicine_name,
        price: medicine.price,
        quantity,
    });
    expect(response.status).toBe(200);
    return response;
};

/** The body of a Place Order request. */
const orderBody = (email) => ({
    email,
    name: 'Buyer',
    phoneNumber: '+15550104242',
    address: '1 Example Street',
});

beforeAll(async () => {
    // The Phase 5 unique indexes are never created at application start-up.
    // The suite creates them explicitly, exactly as an approved migration step
    // would, so the booking and the checkout behave like production.
    await createPhase5Indexes();
});

describe('B3 - Patient health records are User-only', () => {
    /**
     * The Patient self-service endpoints of the health-record module. Every
     * one of them is patient facing and therefore User-only.
     */
    const patientEndpoints = [
        ['get', '/health-records/overview'],
        ['get', '/health-records/profile'],
        ['put', '/health-records/profile'],
        ['get', '/health-records/history'],
        ['post', '/health-records/history'],
        ['get', '/health-records/allergies'],
        ['post', '/health-records/allergies'],
        ['get', '/health-records/prescriptions'],
        ['get', '/health-records/consultations'],
        ['get', '/health-records/documents'],
        ['get', '/health-records/access/grants'],
        ['post', '/health-records/access/grant'],
        ['get', '/health-records/access/logs'],
    ];

    test('a User can read their own Patient endpoints', async () => {
        const { user, token } = await createPatient();
        await seedPatientRecords(user);

        for (const [method, url] of patientEndpoints) {
            // eslint-disable-next-line no-await-in-loop
            const response = await asUser(app, token)[method](url).send({});
            // The empty body may fail the payload validation (400) and a record
            // that does not exist answers 404 - what matters is that the role
            // NEVER blocks the caller.
            expect([200, 201, 400, 404]).toContain(response.status);
            expect(response.status).not.toBe(403);
            expect(response.status).not.toBe(401);
        }
    });

    test('a User can write to their own Patient endpoints', async () => {
        const { token } = await createPatient();

        const profile = await asUser(app, token).put('/health-records/profile').send({
            fullName: 'Alex Patient',
            dateOfBirth: '1990-05-14',
            bloodGroup: 'O+',
            gender: 'Female',
            heightCm: 168,
            weightKg: 63,
        });
        expect(profile.status).toBe(200);

        const history = await asUser(app, token).post('/health-records/history').send({
            condition: 'Seasonal allergic rhinitis',
            diagnosedOn: '2024-05-14',
            status: 'Active',
            treatingDoctor: 'Dr Test',
            notes: 'Managed with antihistamines.',
        });
        expect(history.status).toBe(201);

        const updated = await asUser(app, token)
            .put(`/health-records/history/${history.body._id}`)
            .send({ status: 'Resolved' });
        expect(updated.status).toBe(200);

        const deleted = await asUser(app, token)
            .delete(`/health-records/history/${history.body._id}`);
        expect(deleted.status).toBe(200);

        const allergy = await asUser(app, token).post('/health-records/allergies').send({
            allergen: 'Penicillin',
            reaction: 'Skin rash',
            severity: 'Moderate',
            reportedOn: '2024-01-10',
            notes: '',
        });
        expect(allergy.status).toBe(201);
    });

    test('a User can upload, download and delete their own document', async () => {
        const { token } = await createPatient();

        const upload = await asUser(app, token)
            .post('/health-records/documents')
            .field('title', 'Full blood count report')
            .field('category', 'Lab Report')
            .attach('file', validPdfBuffer(), { filename: 'fbc.pdf', contentType: 'application/pdf' });
        expect(upload.status).toBe(201);

        const download = await asUser(app, token)
            .get(`/health-records/documents/${upload.body._id}/download`);
        expect(download.status).toBe(200);

        const deleted = await asUser(app, token)
            .delete(`/health-records/documents/${upload.body._id}`);
        expect(deleted.status).toBe(200);
    });

    test('a Doctor receives 403 on every Patient endpoint', async () => {
        const { token } = await createDoctor();

        for (const [method, url] of patientEndpoints) {
            // eslint-disable-next-line no-await-in-loop
            const response = await asUser(app, token)[method](url).send({});
            expect(response.status).toBe(403);
            expect(response.body.error).toMatch(/Patient access required/i);
        }
    });

    test('an Admin receives 403 on every Patient endpoint', async () => {
        const { token } = await createAdmin();

        for (const [method, url] of patientEndpoints) {
            // eslint-disable-next-line no-await-in-loop
            const response = await asUser(app, token)[method](url).send({});
            expect(response.status).toBe(403);
            expect(response.body.error).toMatch(/Patient access required/i);
        }
    });

    test('a Doctor cannot upload, download or delete a patient document', async () => {
        const { user, token } = await createPatient();
        const doctor = await createDoctor();
        await seedPatientRecords(user);

        const upload = await asUser(app, doctor.token)
            .post('/health-records/documents')
            .field('title', 'Doctor upload')
            .field('category', 'Lab Report')
            .attach('file', validPdfBuffer(), { filename: 'doctor.pdf', contentType: 'application/pdf' });
        expect(upload.status).toBe(403);

        const download = await asUser(app, doctor.token)
            .get(`/health-records/documents/${user._id}/download`);
        expect(download.status).toBe(403);

        const deleted = await asUser(app, doctor.token)
            .delete(`/health-records/documents/${user._id}`);
        expect(deleted.status).toBe(403);
    });

    test('the cross-patient ownership check still blocks a second patient', async () => {
        const alice = await createPatient('alice@example.com', 'Alice');
        const bob = await createPatient('bob@example.com', 'Bob');
        const bobRecords = await seedPatientRecords(bob.user);

        const update = await asUser(app, alice.token)
            .put(`/health-records/history/${bobRecords.history._id}`)
            .send({ condition: 'Hijacked condition' });
        expect(update.status).toBe(404);

        const remove = await asUser(app, alice.token)
            .delete(`/health-records/history/${bobRecords.history._id}`);
        expect(remove.status).toBe(404);

        const download = await asUser(app, alice.token)
            .get(`/health-records/documents/${bobRecords.document._id}/download`);
        expect(download.status).toBe(404);
    });

    test('an unauthenticated request still receives 401', async () => {
        for (const [method, url] of patientEndpoints) {
            // eslint-disable-next-line no-await-in-loop
            const response = await anon(app)[method](url).send({});
            expect(response.status).toBe(401);
        }
    });
});

describe('B3 - the doctor application lifecycle keeps the User permissions', () => {
    test('a PENDING applicant with role User keeps the User permissions', async () => {
        const { user, token } = await createApplication({ verificationStatus: 'pending' });

        // The lifecycle premise: an applicant still holds the 'User' role.
        expect(user.role).toBe('User');

        const overview = await asUser(app, token).get('/health-records/overview');
        expect(overview.status).toBe(200);

        const cart = await asUser(app, token).get('/cart');
        expect(cart.status).toBe(200);
    });

    test('a REJECTED applicant with role User keeps the User permissions', async () => {
        const { user, token } = await createApplication({ verificationStatus: 'rejected' });

        expect(user.role).toBe('User');

        const overview = await asUser(app, token).get('/health-records/overview');
        expect(overview.status).toBe(200);

        const cart = await asUser(app, token).get('/cart');
        expect(cart.status).toBe(200);
    });

    test('an APPROVED doctor with role Doctor is blocked from the Patient endpoints', async () => {
        const { user, token } = await createDoctor({ verificationStatus: 'approved' });

        expect(user.role).toBe('Doctor');

        const overview = await asUser(app, token).get('/health-records/overview');
        expect(overview.status).toBe(403);
        expect(overview.body.error).toMatch(/Patient access required/i);
    });

    test('a SUSPENDED doctor with role Doctor is blocked from the Patient endpoints', async () => {
        const { user, token } = await createDoctor({ verificationStatus: 'suspended' });

        expect(user.role).toBe('Doctor');

        const overview = await asUser(app, token).get('/health-records/overview');
        expect(overview.status).toBe(403);
        expect(overview.body.error).toMatch(/Patient access required/i);
    });

    test('the B2 MediBot authorization is unchanged for a pending applicant', async () => {
        // The MediBot gate keeps its OWN stricter doctor-profile rule, so the
        // same applicant that keeps the Patient permissions is still refused
        // by the assistant.
        const { token } = await createApplication({ verificationStatus: 'pending' });

        const chat = await asUser(app, token)
            .post('/chat').send({ message: 'Is paracetamol safe?' });
        expect(chat.status).toBe(403);
    });
});

describe('B3 - commerce and shopping are User-only', () => {
    test('a User can access their cart and place a medicine order', async () => {
        const { user, token } = await createPatient();
        const medicine = await createMedicine();

        await addToCart(token, medicine, 2);

        const cart = await asUser(app, token).get('/cart');
        expect(cart.status).toBe(200);
        expect(cart.body.length).toBe(1);

        const order = await asUser(app, token).post('/orders').send(orderBody(user.email));
        expect(order.status).toBe(201);
        expect(order.body.paymentMethod).toBe('cod');
        expect(order.body.totalAmountCents).toBe(2000);
    });

    test('a User can apply a checkout voucher', async () => {
        const { token } = await createPatient();

        const response = await asUser(app, token)
            .post('/vouchers/apply').send({ code: 'rimonsir' });

        expect(response.status).toBe(200);
        expect(response.body.discount).toBe(0.1);
    });

    test('a Doctor cannot access the cart', async () => {
        const { token } = await createDoctor();

        for (const method of ['get', 'post', 'put', 'delete']) {
            // eslint-disable-next-line no-await-in-loop
            const response = await asUser(app, token)[method]('/cart').send({
                items: [{ productId: 'p1', medicineName: 'M', price: 1, quantity: 1 }],
                productId: 'p1',
                medicineName: 'M',
                price: 1,
            });
            expect(response.status).toBe(403);
            expect(response.body.error).toMatch(/Patient access required/i);
        }

        // Nothing was ever written for the doctor.
        expect(await Cart.countDocuments()).toBe(0);
    });

    test('a Doctor cannot place a medicine order', async () => {
        const { token } = await createDoctor();
        const medicine = await createMedicine();

        const response = await asUser(app, token)
            .post('/orders').send(orderBody('doctor@example.com'));

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/Patient access required/i);
        expect(await Order.countDocuments()).toBe(0);
        expect((await Medicine.findById(medicine._id).lean()).onHand).toBe(25);
    });

    test('an Admin cannot use the Patient shopping endpoints', async () => {
        const { token } = await createAdmin();
        const medicine = await createMedicine();

        const cart = await asUser(app, token).get('/cart');
        expect(cart.status).toBe(403);

        const add = await asUser(app, token).post('/cart').send({
            productId: medicine._id.toString(),
            medicineName: medicine.medicine_name,
            price: medicine.price,
            quantity: 1,
        });
        expect(add.status).toBe(403);

        const order = await asUser(app, token)
            .post('/orders').send(orderBody('admin@example.com'));
        expect(order.status).toBe(403);

        const voucher = await asUser(app, token)
            .post('/vouchers/apply').send({ code: 'rimonsir' });
        expect(voucher.status).toBe(403);

        const payment = await asUser(app, token).post('/payments').send({
            orderId: '507f1f77bcf86cd799439011',
            email: 'admin@example.com',
            paymentMethod: 'cod',
            amount: 10,
        });
        expect(payment.status).toBe(403);

        expect(await Cart.countDocuments()).toBe(0);
        expect(await Order.countDocuments()).toBe(0);
    });

    test('the Admin order management and the COD operation keep working', async () => {
        const { user, token } = await createPatient();
        const admin = await createAdmin();
        const medicine = await createMedicine();

        await addToCart(token, medicine, 1);
        const created = await asUser(app, token).post('/orders').send(orderBody(user.email));
        expect(created.status).toBe(201);

        // The Admin lists every order.
        const list = await asUser(app, admin.token).get('/orders');
        expect(list.status).toBe(200);
        expect(list.body.orders).toHaveLength(1);

        // The Admin reads an order that is not their own.
        const single = await asUser(app, admin.token).get(`/orders/${created.body.orderId}`);
        expect(single.status).toBe(200);

        // The Admin updates the fulfillment state.
        const fulfillment = await asUser(app, admin.token)
            .put(`/orders/${created.body.orderId}`).send({ fulfillmentStatus: 'confirmed' });
        expect(fulfillment.status).toBe(200);
        expect(fulfillment.body.fulfillmentStatus).toBe('confirmed');

        // The Admin marks the COD order paid.
        const paid = await asUser(app, admin.token)
            .post(`/orders/${created.body.orderId}/mark-cod-paid`).send({});
        expect(paid.status).toBe(200);
        expect(paid.body.paymentStatus).toBe('paid');
    });

    test('the owner-or-admin access to an order resource is unchanged', async () => {
        const owner = await createPatient('owner@example.com', 'Owner');
        const other = await createPatient('other@example.com', 'Other');
        const admin = await createAdmin();
        const medicine = await createMedicine();

        await addToCart(owner.token, medicine, 1);
        const created = await asUser(app, owner.token).post('/orders').send(orderBody(owner.user.email));
        expect(created.status).toBe(201);
        const orderId = created.body.orderId;

        // The owner may read their own order.
        const ownList = await asUser(app, owner.token).get(`/orders/${owner.user.email}`);
        expect(ownList.status).toBe(200);

        const ownSingle = await asUser(app, owner.token).get(`/orders/${orderId}`);
        expect(ownSingle.status).toBe(200);

        // An administrator may read the order of somebody else.
        const adminList = await asUser(app, admin.token).get(`/orders/${owner.user.email}`);
        expect(adminList.status).toBe(200);

        // A second patient may NOT read it.
        const foreign = await asUser(app, other.token).get(`/orders/${owner.user.email}`);
        expect(foreign.status).toBe(403);
    });
});

describe('B3 - the Patient appointment creation is User-only', () => {
    const originalEnv = { ...process.env };

    beforeEach(() => {
        Stripe.reset();
        process.env.STRIPE_SECRET_KEY = TEST_SECRET_KEY;
        process.env.STRIPE_WEBHOOK_SECRET = TEST_WEBHOOK_SECRET;
        process.env.STRIPE_SUCCESS_URL = TEST_SUCCESS_URL;
        process.env.STRIPE_CANCEL_URL = TEST_CANCEL_URL;
        // The Checkout redirect URLs are PER BUSINESS TYPE. An appointment uses
        // the APPOINTMENT pair, so it can never be sent back to the medicine
        // order return route.
        process.env.STRIPE_APPOINTMENT_SUCCESS_URL = TEST_SUCCESS_URL;
        process.env.STRIPE_APPOINTMENT_CANCEL_URL = TEST_CANCEL_URL;

        require('../services/stripeClient').resetStripeClient();
        // Every session gets its OWN id, because the appointment collection
        // carries a unique index on the Stripe Checkout Session id.
        Stripe.__sessions.create.mockImplementation(async (params) => ({
            id: `cs_test_isolation_${params.metadata.appointmentId}`,
            url: `https://checkout.stripe.com/c/pay/cs_test_isolation_${params.metadata.appointmentId}`,
            payment_intent: `pi_test_isolation_${params.metadata.appointmentId}`,
            payment_status: 'paid',
            status: 'complete',
            amount_total: 10000,
            currency: 'usd',
            metadata: params.metadata,
        }));
    });

    afterEach(() => {
        process.env = { ...originalEnv };
        require('../services/stripeClient').resetStripeClient();
    });

    const bookingBody = (profile) => ({
        doctorId: profile._id.toString(),
        date: '2026-03-02',
        time: '09:00',
        idempotencyKey: 'isolation-booking-key-0001',
    });

    test('a User can create an appointment', async () => {
        const { token } = await createPatient();
        const doctor = await createBookingDoctor();

        const response = await asUser(app, token)
            .post('/appointments').send(bookingBody(doctor.profile));

        expect(response.status).toBe(201);
        expect(response.body.appointmentStatus).toBe('Reserved');
        expect(response.body.paymentStatus).toBe('pending');
        expect(response.body.paymentMethod).toBe('stripe');
    });

    test('a Doctor cannot create a Patient appointment', async () => {
        const doctor = await createBookingDoctor();

        const response = await asUser(app, doctor.token)
            .post('/appointments').send(bookingBody(doctor.profile));

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/Patient access required/i);
        expect(await Appointment.countDocuments()).toBe(0);
    });

    test('an Admin cannot create a Patient appointment', async () => {
        const admin = await createAdmin();
        const doctor = await createBookingDoctor();

        const response = await asUser(app, admin.token)
            .post('/appointments').send(bookingBody(doctor.profile));

        expect(response.status).toBe(403);
        expect(response.body.error).toMatch(/Patient access required/i);
        expect(await Appointment.countDocuments()).toBe(0);
    });

    test('the Admin appointment management keeps working', async () => {
        const admin = await createAdmin();
        const doctor = await createBookingDoctor();

        const appointment = await Appointment.create({
            userEmail: 'patient@example.com',
            doctorId: doctor.profile._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '09:00',
            status: 'Pending',
        });

        const list = await asUser(app, admin.token).get('/appointments');
        expect(list.status).toBe(200);
        expect(list.body.appointments).toHaveLength(1);

        const single = await asUser(app, admin.token).get(`/appointments/${appointment._id}`);
        expect(single.status).toBe(200);
    });

    test('the approved Doctor appointment operations keep working', async () => {
        const doctor = await createBookingDoctor();

        const appointment = await Appointment.create({
            userEmail: 'patient@example.com',
            doctorId: doctor.profile._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '09:00',
            status: 'Pending',
            appointmentStatus: 'Confirmed',
            paymentStatus: 'paid',
        });

        const list = await asUser(app, doctor.token).get('/doctor/appointments');
        expect(list.status).toBe(200);

        const single = await asUser(app, doctor.token).get(`/doctor/appointments/${appointment._id}`);
        expect(single.status).toBe(200);

        const completed = await asUser(app, doctor.token)
            .put(`/appointments/${appointment._id}/complete`)
            .send({ date: '2026-03-02', time: '09:00' });
        expect(completed.status).toBe(200);
        expect(completed.body.appointment.appointmentStatus).toBe('Completed');
    });

    test('the owner-or-admin access to an appointment resource is unchanged', async () => {
        const owner = await createPatient('owner@example.com', 'Owner');
        const other = await createPatient('other@example.com', 'Other');
        const admin = await createAdmin();
        const doctor = await createBookingDoctor();

        const appointment = await Appointment.create({
            userEmail: owner.user.email,
            userId: owner.user._id,
            doctorId: doctor.profile._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '09:00',
            status: 'Pending',
        });

        const own = await asUser(app, owner.token).get(`/appointments/${owner.user.email}`);
        expect(own.status).toBe(200);

        const adminRead = await asUser(app, admin.token).get(`/appointments/${appointment._id}`);
        expect(adminRead.status).toBe(200);

        const foreign = await asUser(app, other.token).get(`/appointments/${owner.user.email}`);
        expect(foreign.status).toBe(403);
    });

    test('a canonical appointment stays Stripe-only', async () => {
        const { token } = await createPatient();
        const doctor = await createBookingDoctor();

        const created = await asUser(app, token)
            .post('/appointments').send(bookingBody(doctor.profile));
        expect(created.status).toBe(201);

        // The mock payment route can never mark a canonical appointment paid.
        const paid = await asUser(app, token)
            .put(`/appointments/${created.body.appointmentId}/pay`)
            .send({ date: '2026-03-02', time: '09:00' });
        expect(paid.status).toBe(409);
        expect(paid.body.code).toBe('appointment/stripe-only-payment');

        const stored = await Appointment.findById(created.body.appointmentId).lean();
        expect(stored.paymentStatus).toBe('pending');
        expect(stored.appointmentStatus).toBe('Reserved');
    });

    test('the public doctor availability stays public', async () => {
        const doctor = await createBookingDoctor();

        const response = await anon(app)
            .get(`/appointments/availability/${doctor.profile._id}`);

        expect(response.status).toBe(200);
    });
});

describe('Phase 2A - a cancelled record leaves the patient list but stays with the admin', () => {
    test('a cancelled canonical order is hidden from the patient list and kept for the admin', async () => {
        const owner = await createPatient('phase2a-order-owner@example.com', 'Owner');
        const admin = await createAdmin('phase2a-order-admin@example.com', 'Admin');
        const medicine = await createMedicine();

        await addToCart(owner.token, medicine, 1);
        const created = await asUser(app, owner.token)
            .post('/orders').send(orderBody(owner.user.email));
        expect(created.status).toBe(201);
        const orderId = created.body.orderId;

        // The real cancellation path soft-cancels the order and keeps it.
        const cancelled = await asUser(app, owner.token)
            .delete(`/orders/${orderId}`).send({});
        expect(cancelled.status).toBe(200);

        const stored = await Order.findById(orderId).lean();
        expect(stored).toBeTruthy();
        expect(stored.fulfillmentStatus).toBe('cancelled');

        // The PATIENT list is the active list: the cancelled order is gone.
        const patientList = await asUser(app, owner.token).get(`/orders/${owner.user.email}`);
        expect(patientList.status).toBe(200);
        expect(patientList.body.map((order) => order._id)).not.toContain(orderId);

        // The ADMIN list still contains the cancelled order.
        const adminList = await asUser(app, admin.token).get(`/orders/${owner.user.email}`);
        expect(adminList.status).toBe(200);
        expect(adminList.body.map((order) => order._id)).toContain(orderId);
    });

    test('a legacy order without a payment method stays in the patient list', async () => {
        const owner = await createPatient('phase2a-legacy-owner@example.com', 'Owner');

        // A LEGACY order was written before `paymentMethod` existed, so the
        // field is absent entirely.
        const legacy = await Order.collection.insertOne({
            email: owner.user.email,
            name: 'Legacy',
            phoneNumber: '0',
            address: 'Street',
            items: [{ productId: 'p1', medicineName: 'M', quantity: 1, price: 5 }],
            total_price: 5,
            status: 'Pending',
            order_date: new Date(),
        });

        const patientList = await asUser(app, owner.token).get(`/orders/${owner.user.email}`);
        expect(patientList.status).toBe(200);
        expect(patientList.body.map((order) => order._id))
            .toContain(legacy.insertedId.toString());
    });

    test('a cancelled appointment is hidden from the patient list and kept for the admin', async () => {
        const owner = await createPatient('phase2a-appointment-owner@example.com', 'Owner');
        const admin = await createAdmin('phase2a-appointment-admin@example.com', 'Admin');
        const doctor = await createBookingDoctor();

        // A CANCELLED appointment is the persisted state of the guarded
        // cancellation transition, which is already covered elsewhere.
        const cancelled = await Appointment.create({
            userEmail: owner.user.email,
            userId: owner.user._id,
            doctorId: doctor.profile._id,
            date: new Date('2026-03-02T00:00:00.000Z'),
            time: '09:00',
            status: 'Pending',
            appointmentStatus: 'Cancelled',
            paymentStatus: 'failed',
        });

        // A non-cancelled appointment of the same patient stays visible.
        const active = await Appointment.create({
            userEmail: owner.user.email,
            userId: owner.user._id,
            doctorId: doctor.profile._id,
            date: new Date('2026-03-03T00:00:00.000Z'),
            time: '10:00',
            status: 'Pending',
            appointmentStatus: 'Confirmed',
            paymentStatus: 'paid',
        });

        const patientList = await asUser(app, owner.token).get(`/appointments/${owner.user.email}`);
        expect(patientList.status).toBe(200);
        const patientIds = patientList.body.map((appointment) => appointment._id);
        expect(patientIds).not.toContain(cancelled._id.toString());
        expect(patientIds).toContain(active._id.toString());

        const adminList = await asUser(app, admin.token).get(`/appointments/${owner.user.email}`);
        expect(adminList.status).toBe(200);
        expect(adminList.body.map((appointment) => appointment._id))
            .toContain(cancelled._id.toString());
    });
});


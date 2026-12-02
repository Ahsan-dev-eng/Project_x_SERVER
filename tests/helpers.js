const jwt = require('jsonwebtoken');
const request = require('supertest');

const {
    User,
    Doctor,
    ConsentGrant,
    HealthProfile,
    MedicalHistory,
    Allergy,
    MedicalDocument,
} = require('../models');

const TEST_JWT_SECRET = 'test-secret-value-that-is-long-enough-1234567890';

/** Signs a legacy session JWT for a user, exactly like POST /login does. */
const tokenFor = (user) => jwt.sign(
    { email: user.email },
    TEST_JWT_SECRET,
    { expiresIn: '1h' }
);

/** Creates a patient account and returns `{ user, token }`. */
const createPatient = async (email = 'patient@example.com', name = 'Test Patient') => {
    const user = await User.create({ email, name, role: 'User' });
    return { user, token: tokenFor(user) };
};

/** Creates an admin account and returns `{ user, token }`. */
const createAdmin = async (email = 'admin@example.com', name = 'Test Admin') => {
    const user = await User.create({ email, name, role: 'Admin' });
    return { user, token: tokenFor(user) };
};

/**
 * Creates a doctor account with a linked, approved catalogue profile.
 * Returns `{ user, profile, token }`.
 */
const createDoctor = async ({
    email = 'doctor@example.com',
    name = 'Dr Test',
    specializations = 'General Medicine',
    verificationStatus = 'approved',
} = {}) => {
    const user = await User.create({ email, name, role: 'Doctor' });
    const profile = await Doctor.create({
        name,
        specializations,
        consultation_fee: 100,
        userId: user._id,
        verificationStatus,
        verifiedAt: verificationStatus === 'approved' ? new Date() : null,
    });
    return { user, profile, token: tokenFor(user) };
};

/**
 * Creates a plain applicant account - a normal `User` with no doctor role.
 * This is the account a person holds while their doctor application is
 * pending.
 */
const createApplicant = async (email = 'applicant@example.com', name = 'Test Applicant') => {
    const user = await User.create({ email, name, role: 'User' });
    return { user, token: tokenFor(user) };
};

/**
 * Creates a pending self-registration application for an applicant.
 * Returns `{ user, profile, token }`.
 */
const createApplication = async ({
    email = 'applicant@example.com',
    name = 'Test Applicant',
    verificationStatus = 'pending',
    licenseNumber,
    credentialDocuments = [],
} = {}) => {
    const user = await User.create({ email, name, role: 'User' });
    const profile = await Doctor.create({
        name,
        specializations: 'General Medicine',
        consultation_fee: 0,
        userId: user._id,
        verificationStatus,
        isSelfRegistration: true,
        applicationSubmittedAt: new Date(),
        credentialDocuments,
        ...(licenseNumber ? { licenseNumber } : {}),
    });
    return { user, profile, token: tokenFor(user) };
};

/** Creates a consent grant. */
const createGrant = async ({ patient, doctor, scopes = ['history'], expiresOn = null, status = 'Active' }) => {
    return ConsentGrant.create({
        patientId: patient._id,
        doctorId: doctor._id,
        doctorName: doctor.name || '',
        doctorSpecialty: 'General Medicine',
        recordScopes: scopes,
        status,
        grantedAt: new Date(),
        expiresOn,
        revokedAt: status === 'Revoked' ? new Date() : null,
    });
};

/** Seeds a patient's health records. */
const seedPatientRecords = async (patient) => {
    const profile = await HealthProfile.create({
        patientId: patient._id,
        fullName: 'Test Patient',
        dateOfBirth: new Date('1990-05-14T00:00:00.000Z'),
        bloodGroup: 'O+',
        gender: 'Female',
        heightCm: 168,
        weightKg: 63,
    });
    const history = await MedicalHistory.create({
        patientId: patient._id,
        condition: 'Seasonal allergic rhinitis',
        diagnosedOn: new Date('2024-05-14T00:00:00.000Z'),
        status: 'Active',
        treatingDoctor: 'Dr Test',
        notes: 'Managed with antihistamines.',
    });
    const allergy = await Allergy.create({
        patientId: patient._id,
        allergen: 'Penicillin',
        reaction: 'Skin rash',
        severity: 'Moderate',
        reportedOn: new Date('2024-01-10T00:00:00.000Z'),
        notes: '',
    });
    const document = await MedicalDocument.create({
        patientId: patient._id,
        title: 'Full blood count report',
        category: 'Lab Report',
        fileName: 'fbc-report.pdf',
        mimeType: 'application/pdf',
        size: 4,
        storageKey: `health-records/documents/${patient._id}/test.pdf`,
        // The current provider - a legacy "firebase-storage" record is
        // rejected with 503 by `assertCurrentProvider`.
        storageProvider: 'supabase-storage',
        storageBucket: 'health-records-test',
        uploadedAt: new Date(),
    });
    return { profile, history, allergy, document };
};

/** A tiny valid PDF (header + body) used for upload signature tests. */
const validPdfBuffer = () => Buffer.from(
    '%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n',
    'utf8'
);

/** A PNG header followed by arbitrary bytes. */
const validPngBuffer = () => Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    Buffer.from('test-image-bytes'),
]);

/** Bytes that claim to be a PDF but do not carry the PDF signature. */
const fakePdfBuffer = () => Buffer.from('this is definitely not a pdf', 'utf8');

/**
 * Issues an unauthenticated request against the Express app.
 *
 * NOTE: `app.get(url)` on an Express application REGISTERS a route, it does
 * not perform a request. Every test must go through supertest.
 */
const anon = (app) => {
    const agent = request(app);
    return {
        get: (url) => agent.get(url),
        post: (url) => agent.post(url),
        put: (url) => agent.put(url),
        patch: (url) => agent.patch(url),
        delete: (url) => agent.delete(url),
    };
};

/** Issues an authenticated request against the Express app. */
const asUser = (app, token) => {
    const agent = request(app);
    const call = (method, url) => agent[method](url).set('Authorization', `Bearer ${token}`);
    return {
        get: (url) => call('get', url),
        post: (url) => call('post', url),
        put: (url) => call('put', url),
        patch: (url) => call('patch', url),
        delete: (url) => call('delete', url),
    };
};

module.exports = {
    TEST_JWT_SECRET,
    tokenFor,
    createPatient,
    createAdmin,
    createDoctor,
    createApplicant,
    createApplication,
    createGrant,
    seedPatientRecords,
    validPdfBuffer,
    validPngBuffer,
    fakePdfBuffer,
    anon,
    asUser,
};
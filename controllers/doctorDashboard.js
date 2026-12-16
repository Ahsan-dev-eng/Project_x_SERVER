const {
    Appointment,
    ConsentGrant,
    User,
    APPOINTMENT_STATUSES,
    normalizeEmail,
    emailPattern,
} = require('../models');

/**
 * Doctor dashboard controllers (Phase 2 / backend Phase 1).
 *
 * SECURITY RULES ENFORCED HERE
 * ----------------------------
 * - The doctor is ALWAYS the one `requireDoctor` resolved from the verified
 *   token. The profile is read from `req.doctorProfile` and the appointment
 *   scope from `req.doctorId` (the catalogue `doctor_info` id, which is what
 *   `appointments.doctorId` references). A doctor id in the body, the query
 *   string or the path is NEVER read, so one doctor can never see another
 *   doctor's profile or appointments.
 * - No patient identifier and no health record is ever included. The overview
 *   returns COUNTS only; the consent grant count is a scalar aggregate that
 *   respects the grant status and the expiry date.
 * - The credential documents, their storage keys, the licence number, the
 *   Firebase uid and the account linkage are NOT part of the response. Only
 *   whether a licence number exists on file is reported.
 */

/**
 * The professional fields a doctor profile is expected to carry.
 *
 * These are the fields the doctor application form collects, so "profile
 * complete" means the same thing here as it does in the application flow.
 */
const REQUIRED_PROFILE_FIELDS = [
    'name', 'qualifications', 'specializations', 'contact', 'hospital', 'location',
];

/** Fields that improve the profile but are not mandatory. */
const OPTIONAL_PROFILE_FIELDS = ['image', 'experience', 'department', 'availability'];

/**
 * True when a profile field carries a usable value.
 *
 * `0` counts as PRESENT (a doctor with zero years of experience, or a
 * catalogue rating of zero, still filled the field in), while `undefined`,
 * `null`, an empty string and an empty array do not.
 */
const isPresent = (value) => {
    if (value === undefined || value === null) return false;
    if (typeof value === 'string') return value.trim().length > 0;
    if (Array.isArray(value)) return value.length > 0;
    return true;
};

/** Converts a Mongoose array (or a plain one) into a plain JS array. */
const toPlainArray = (value) => (Array.isArray(value) ? Array.from(value) : []);

/**
 * The start of the current server-local day.
 *
 * The day boundaries follow the SAME convention the existing doctor
 * availability route uses (`GET /doctors/:doctorId/availability` in
 * `routes/catalog.js`), so "today" means the same thing in both places.
 */
const startOfLocalDay = (reference) => {
    const start = new Date(reference);
    start.setHours(0, 0, 0, 0);
    return start;
};

/** The start of the day after the current server-local day. */
const endOfLocalDay = (reference) => {
    const end = startOfLocalDay(reference);
    end.setDate(end.getDate() + 1);
    return end;
};

/**
 * How complete the doctor's professional profile is.
 *
 * Mirrors the shape of the patient overview (`GET /health-records/overview`):
 * a boolean that says whether everything mandatory is there, plus a
 * percentage that includes the optional fields.
 */
const profileCompletion = (profile) => {
    const requiredPresent = REQUIRED_PROFILE_FIELDS.filter((field) => isPresent(profile[field]));
    const optionalPresent = OPTIONAL_PROFILE_FIELDS.filter((field) => isPresent(profile[field]));
    const totalFields = REQUIRED_PROFILE_FIELDS.length + OPTIONAL_PROFILE_FIELDS.length;
    const completion = Math.round(
        ((requiredPresent.length + optionalPresent.length) / totalFields) * 100
    );
    return {
        profileComplete: requiredPresent.length === REQUIRED_PROFILE_FIELDS.length,
        profileCompletion: completion,
    };
};

/**
 * The public view of a doctor's own professional profile.
 *
 * The field list is EXPLICIT so a new column on `doctor_info` can never leak
 * into this response by accident.
 */
const doctorProfilePayload = (profile, user) => ({
    _id: profile._id,
    name: profile.name || '',
    // The account email lives on `usersInfo`, not on the catalogue profile.
    email: (user && user.email) || '',
    image: profile.image || '',
    qualifications: profile.qualifications || '',
    specializations: profile.specializations || '',
    // The catalogue exposes these two aliases, so the dashboard keeps the
    // same contract as `GET /doctor_info/:id`.
    specialization: profile.specializations || '',
    specialty: profile.specializations || '',
    department: profile.department || '',
    experience: typeof profile.experience === 'number' ? profile.experience : null,
    contact: profile.contact || '',
    hospital: profile.hospital || '',
    location: profile.location || '',
    consultation_fee: typeof profile.consultation_fee === 'number' ? profile.consultation_fee : 0,
    availability: toPlainArray(profile.availability),
    rating: typeof profile.rating === 'number' ? profile.rating : 0,
    top_rated: profile.top_rated === true,
    // --- verification information ---------------------------------------
    verificationStatus: profile.verificationStatus,
    verifiedAt: profile.verifiedAt || null,
    verificationNote: profile.verificationNote || '',
    isSelfRegistration: profile.isSelfRegistration === true,
    applicationSubmittedAt: profile.applicationSubmittedAt || null,
    // Whether a licence number exists on file. The NUMBER itself is not
    // returned, matching the applicant-facing status payload.
    licenseNumberOnFile: typeof profile.licenseNumber === 'string'
        && profile.licenseNumber.trim().length > 0,
    ...profileCompletion(profile),
});

/**
 * GET /doctor/profile
 *
 * The authenticated doctor's own professional profile.
 *
 * The doctor is identified ONLY by the verified token - there is no doctor id
 * in the path, the query string or the body, so there is no way to ask for
 * somebody else's profile.
 */
const getDoctorProfile = async (req, res) => {
    try {
        const profile = req.doctorProfile;
        // `requireDoctor` already refuses an unlinked profile with a 403, so
        // this is only a defensive fallback.
        if (!profile) {
            return res.status(404).json({ error: 'Doctor profile not found' });
        }
        return res.json(doctorProfilePayload(profile, req.user));
    } catch (err) {
        console.error('Error fetching doctor profile:', err);
        return res.status(500).json({ error: 'Error fetching doctor profile' });
    }
};

/**
 * GET /doctor/dashboard/overview
 *
 * The aggregate counters of the doctor dashboard.
 *
 * Every appointment metric is scoped to the catalogue profile id, which is
 * what `appointments.doctorId` references. A doctor therefore only ever
 * counts their OWN appointments.
 *
 * The status breakdown is produced by GROUPING the statuses that actually
 * exist in the collection. Only 'Pending' (the schema default) and 'Paid'
 * (set by `PUT /appointments/:id/pay`) are written by the current business
 * logic, so no other status is assumed.
 *
 * No patient identity and no health data is included.
 */
const getDashboardOverview = async (req, res) => {
    try {
        const profile = req.doctorProfile;
        if (!profile) {
            return res.status(404).json({ error: 'Doctor profile not found' });
        }

        const now = new Date();
        const todayStart = startOfLocalDay(now);
        const tomorrowStart = endOfLocalDay(now);

        // `req.doctorId` is the catalogue `doctor_info` id, which is exactly
        // what `appointments.doctorId` references. `req.doctorUserId` is the
        // `usersInfo` id, which is what `consent_grants.doctorId` references.
        const doctorProfileId = req.doctorId || profile._id;
        const doctorUserId = req.doctorUserId || req.user._id;

        // One aggregation, one round trip, three counters.
        const [facets] = await Appointment.aggregate([
            { $match: { doctorId: doctorProfileId } },
            {
                $facet: {
                    byStatus: [
                        {
                            $group: {
                                // A document stored without a status predates
                                // the default, so it counts as 'Pending'.
                                _id: { $ifNull: ['$status', 'Pending'] },
                                count: { $sum: 1 },
                            },
                        },
                    ],
                    upcoming: [
                        { $match: { date: { $gte: todayStart } } },
                        { $count: 'count' },
                    ],
                    today: [
                        { $match: { date: { $gte: todayStart, $lt: tomorrowStart } } },
                        { $count: 'count' },
                    ],
                },
            },
        ]);

        const byStatus = {};
        let totalAppointments = 0;
        (facets && facets.byStatus ? facets.byStatus : []).forEach((row) => {
            byStatus[row._id] = row.count;
            totalAppointments += row.count;
        });

        // The patients who granted this doctor access. Only ACTIVE, unexpired
        // grants are counted, and no patient identity is returned.
        const consentingPatients = await ConsentGrant.countDocuments({
            doctorId: doctorUserId,
            status: 'Active',
            $or: [{ expiresOn: null }, { expiresOn: { $gt: now } }],
        });

        const completion = profileCompletion(profile);

        return res.json({
            verificationStatus: profile.verificationStatus,
            verifiedAt: profile.verifiedAt || null,
            profileComplete: completion.profileComplete,
            profileCompletion: completion.profileCompletion,
            counts: {
                appointments: totalAppointments,
                appointmentsPending: byStatus.Pending || 0,
                appointmentsPaid: byStatus.Paid || 0,
                appointmentsUpcoming: (facets && facets.upcoming && facets.upcoming[0])
                    ? facets.upcoming[0].count
                    : 0,
                appointmentsToday: (facets && facets.today && facets.today[0])
                    ? facets.today[0].count
                    : 0,
                consentingPatients,
            },
            appointmentsByStatus: byStatus,
        });
    } catch (err) {
        console.error('Error fetching doctor dashboard overview:', err);
        return res.status(500).json({ error: 'Error fetching doctor dashboard overview' });
    }
};

/**
 * The appointment fields the doctor dashboard is allowed to return.
 *
 * The projection is explicit so a column added to the `appointments`
 * collection later can never leak into this response by accident.
 */
const DOCTOR_APPOINTMENT_FIELDS = '_id doctorId userEmail date time status appointmentStatus paymentStatus';

/** The default page size of the doctor appointment list. */
const DEFAULT_APPOINTMENT_LIMIT = 10;

/**
 * The start of a `YYYY-MM-DD` calendar day in UTC.
 *
 * A booking date is stored as `new Date('YYYY-MM-DD')`, which is UTC midnight,
 * so the calendar-day filters use the same frame. An `endDate` therefore
 * covers the WHOLE of that day.
 */
const startOfUtcDay = (value) => new Date(`${value}T00:00:00.000Z`);

/** The start of the day AFTER a `YYYY-MM-DD` calendar day (exclusive end). */
const startOfNextUtcDay = (value) => {
    const next = startOfUtcDay(value);
    next.setUTCDate(next.getUTCDate() + 1);
    return next;
};

/**
 * Maps a requested status onto the canonical value the backend stores.
 *
 * The status is read from `req.query`, which Express 5 exposes through a
 * GETTER: every access re-parses the query string and returns a NEW object,
 * so a value written by a validator is never persisted. The canonicalisation
 * therefore has to happen here, on the raw value.
 *
 * @param {*} value the raw query value
 * @returns {string|null} the canonical status, or null when there is none
 */
const canonicalAppointmentStatus = (value) => {
    if (typeof value !== 'string') return null;
    const wanted = value.trim().toLowerCase();
    return APPOINTMENT_STATUSES.find((status) => status.toLowerCase() === wanted) || null;
};

/**
 * Resolves the patient account behind an appointment's `userEmail`.
 *
 * The appointment schema stores the patient's EMAIL address, not a user id,
 * so the account is resolved from that stored value. The email always comes
 * from the appointment document - a doctor never supplies it.
 *
 * The lookup is:
 *   - case insensitive, because `usersInfo.email` was lower-cased by the
 *     schema while some legacy rows were written before that happened;
 *   - bounded to the addresses actually present on the current page, so a
 *     listing costs exactly ONE additional query no matter how long it is;
 *   - ambiguity safe: if two accounts somehow share an address, NO patient
 *     information is returned for that address.
 *
 * Only the fields a doctor legitimately needs for appointment management are
 * resolved: the display name and the address the appointment already carries.
 * The account role and the Firebase uid are NEVER returned.
 *
 * @param {Array<string>} emails the stored `userEmail` values
 * @returns {Promise<Map<string, {name: string, email: string}>>} keyed by the
 *   normalised email address
 */
const resolvePatients = async (emails) => {
    const resolved = new Map();

    const wanted = [];
    (emails || []).forEach((email) => {
        const key = normalizeEmail(email);
        if (key && !wanted.includes(key)) wanted.push(key);
    });
    if (!wanted.length) return resolved;

    const patterns = wanted
        .map((email) => emailPattern(email))
        .filter(Boolean)
        // `$or` takes a list of QUERY OBJECTS, so every pattern has to be
        // wrapped in `{ email: ... }`.
        .map((pattern) => ({ email: pattern }));
    if (!patterns.length) return resolved;

    const users = await User.find({ $or: patterns })
        .select('name email')
        .lean();

    // Group the matches by their normalised address so an ambiguous address
    // can be detected.
    const grouped = new Map();
    users.forEach((user) => {
        const key = normalizeEmail(user.email);
        if (!key) return;
        if (!grouped.has(key)) grouped.set(key, []);
        grouped.get(key).push(user);
    });

    grouped.forEach((matches, key) => {
        // Zero matches means "no profile" and more than one means "the
        // identity is ambiguous". Both cases resolve to no patient details.
        if (matches.length !== 1) return;
        resolved.set(key, {
            name: matches[0].name || '',
            email: matches[0].email || '',
        });
    });

    return resolved;
};

/**
 * The public view of one appointment for the doctor dashboard.
 *
 * @param {object} appointment the lean appointment document
 * @param {Map<string, object>} patients the resolved patient accounts
 */
const doctorAppointmentPayload = (appointment, patients) => {
    const key = normalizeEmail(appointment.userEmail);
    return {
        _id: appointment._id,
        doctorId: appointment.doctorId,
        userEmail: appointment.userEmail || '',
        date: appointment.date || null,
        time: appointment.time || '',
        // A document written before the default existed is a 'Pending' one.
        status: appointment.status || APPOINTMENT_STATUSES[0],
        // The canonical LIFECYCLE state of the appointment, i.e. the real
        // booking state: 'Reserved' | 'Confirmed' | 'Completed' | 'Cancelled' |
        // 'Expired'. It is written by the server only - the verified Stripe
        // webhook moves 'Reserved' to 'Confirmed'. It is NEVER derived from
        // `status` or from `paymentStatus`, so an appointment that predates the
        // lifecycle reports `null`.
        appointmentStatus: appointment.appointmentStatus ?? null,
        // The PAYMENT state of the appointment, which is a separate concept
        // from the booking state above. It is the canonical `paymentStatus`
        // written by the verified Stripe payment transition, so it is never
        // inferred from `status`. A legacy appointment that predates the
        // payment lifecycle has no payment state and reports `null`.
        paymentStatus: appointment.paymentStatus ?? null,
        // `null` when the patient account cannot be resolved unambiguously.
        patient: (key && patients.get(key)) || null,
    };
};

/**
 * GET /doctor/appointments
 *
 * The appointments belonging to the authenticated doctor.
 *
 * OWNERSHIP
 * ---------
 * The query is scoped to `req.doctorId`, the catalogue `doctor_info` id that
 * `appointments.doctorId` references. A doctor id in the query string is
 * never read, so one doctor can never list another doctor's appointments.
 *
 * READ ONLY
 * ---------
 * The application has no doctor-facing status mutation. The only status
 * transitions that exist are 'Pending' (creation) and 'Paid' (the patient's
 * payment endpoint), and cancellation is a hard delete owned by the patient or
 * an administrator. This endpoint therefore only READS.
 *
 * No patient health record is touched: the patient block carries the display
 * name and the address the appointment already stores, nothing else. Access
 * to a patient's records still requires the consent-aware endpoints.
 */
const getDoctorAppointments = async (req, res) => {
    try {
        const doctorProfileId = req.doctorId;
        if (!doctorProfileId) {
            return res.status(404).json({ error: 'Doctor profile not found' });
        }

        const page = Math.max(1, Number(req.query.page) || 1);
        const limit = Math.min(100, Math.max(1, Number(req.query.limit) || DEFAULT_APPOINTMENT_LIMIT));
        const skip = (page - 1) * limit;

        const filter = { doctorId: doctorProfileId };
        const requestedStatus = canonicalAppointmentStatus(req.query.status);
        if (requestedStatus) {
            filter.status = requestedStatus;
        }
        if (req.query.startDate || req.query.endDate) {
            filter.date = {};
            if (req.query.startDate) filter.date.$gte = startOfUtcDay(req.query.startDate);
            if (req.query.endDate) filter.date.$lt = startOfNextUtcDay(req.query.endDate);
        }

        // The date is the primary sort and `_id` is the tie-breaker, so the
        // pagination is stable when two appointments share a date and time.
        const sort = req.query.sort === 'date_desc'
            ? { date: -1, time: -1, _id: -1 }
            : { date: 1, time: 1, _id: 1 };

        const [appointments, total] = await Promise.all([
            Appointment.find(filter)
                .select(DOCTOR_APPOINTMENT_FIELDS)
                .sort(sort)
                .skip(skip)
                .limit(limit)
                .lean(),
            Appointment.countDocuments(filter),
        ]);

        const patients = await resolvePatients(appointments.map((item) => item.userEmail));

        return res.json({
            appointments: appointments.map((item) => doctorAppointmentPayload(item, patients)),
            pagination: {
                page,
                limit,
                total,
                totalPages: Math.ceil(total / limit),
            },
        });
    } catch (err) {
        console.error('Error fetching doctor appointments:', err);
        return res.status(500).json({ error: 'Error fetching doctor appointments' });
    }
};

/**
 * GET /doctor/appointments/:id
 *
 * A single appointment of the authenticated doctor.
 *
 * The lookup is `{ _id, doctorId: req.doctorId }`, so an appointment that
 * belongs to somebody else is simply not found. The answer is identical to
 * the answer for an id that does not exist at all, which means the endpoint
 * cannot be used to discover another doctor's appointment ids.
 */
const getDoctorAppointment = async (req, res) => {
    try {
        const doctorProfileId = req.doctorId;
        if (!doctorProfileId) {
            return res.status(404).json({ error: 'Doctor profile not found' });
        }

        const appointment = await Appointment.findOne({
            _id: req.params.id,
            doctorId: doctorProfileId,
        }).select(DOCTOR_APPOINTMENT_FIELDS).lean();

        if (!appointment) {
            return res.status(404).json({ error: 'Appointment not found' });
        }

        const patients = await resolvePatients([appointment.userEmail]);

        return res.json(doctorAppointmentPayload(appointment, patients));
    } catch (err) {
        console.error('Error fetching doctor appointment:', err);
        return res.status(500).json({ error: 'Error fetching doctor appointment' });
    }
};

module.exports = {
    doctorProfilePayload,
    getDoctorProfile,
    getDashboardOverview,
    getDoctorAppointments,
    getDoctorAppointment,
};
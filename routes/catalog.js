const express = require('express');
const mongoose = require('mongoose');

const {
    Medicine,
    Doctor,
    Appointment,
    Article,
    Review,
    InventoryAuditLog,
    publicDoctorFilter,
} = require('../models');
const { requireAdmin } = require('../middleware/auth');
const { writeLimiter, reviewLimiter } = require('../middleware/rateLimiter');
const { applyManualStockOperation, StockError } = require('../services/inventory');
const { TransactionUnavailableError } = require('../services/transaction');
const { getSlotDurationMinutes } = require('../services/appointmentAvailability');
const {
    handleValidation,
    paginationValidation,
    medicineCreateValidation,
    medicineIdParamValidation,
    inventoryStockAdjustmentValidation,
    inventoryAuditHistoryValidation,
    rejectUnknownFields,
    doctorIdParamValidation,
    doctorUpdateValidation,
    reviewValidation,
} = require('../middleware/validators');

const router = express.Router();

// ---------------------------------------------------------------------------
// Public doctor payload
// ---------------------------------------------------------------------------

/**
 * The PUBLIC view of one doctor.
 *
 * It is the doctor document with the `toJSON` transform applied (so the
 * `specialization` / `specialty` aliases are present and the private
 * application internals are already stripped) and with a few extra fields
 * removed.
 *
 * WHY THESE FIELDS ARE EXCLUDED
 * -----------------------------
 * - `contact` is the doctor's personal phone number. It is part of the
 *   professional profile the doctor maintains for their own dashboard, but it
 *   is NOT a public booking channel and it must not be harvested by an
 *   anonymous visitor who simply walks the public catalogue. The
 *   authenticated doctor still receives it from `GET /doctor/profile`.
 * - `userId` is the ACCOUNT LINKAGE - the internal id of the `usersInfo`
 *   document that owns the profile. It is an implementation detail and is
 *   never published.
 * - `verifiedBy` is the internal id of the administrator who approved the
 *   profile. It is an audit detail and is never published.
 *
 * The authenticated endpoints (`GET /doctor/profile`, `GET /admin/doctors`)
 * keep their own explicit projections and are unaffected.
 *
 * THE PUBLIC AVAILABILITY SURFACE
 * -------------------------------
 * The doctor dashboard (`PUT /doctor/availability`) writes the canonical
 * Phase 5 configuration: `weeklyWorkingHours`, `timeZone` and
 * `slotDurationMinutes`. It does NOT write the legacy `availability` array
 * (the weekday names), so that array stays empty on a doctor who configured
 * their schedule in the dashboard.
 *
 * The three availability fields are therefore set EXPLICITLY here, so the
 * public catalogue always carries the configured schedule and a later change
 * to the model's own serialisation can never silently drop it.
 *
 * - `availability` is passed through UNCHANGED. A client that still reads the
 *   legacy array keeps working exactly as before.
 * - `weeklyWorkingHours` is the canonical list of `{ day, start, end }`
 *   intervals in the doctor's local time.
 * - `timeZone` is the stored IANA identifier. It stays `null` for a profile
 *   that never configured one - no time zone is invented for the visitor.
 * - `slotDurationMinutes` is the effective slot length, resolved by the very
 *   same helper the slot generator uses, so the published value always
 *   matches the slots a patient can actually book.
 *
 * @param {object} doctor a doctor document (or a plain object)
 * @returns {object} the public payload
 */
const publicDoctorPayload = (doctor) => {
    const plain = (doctor && typeof doctor.toJSON === 'function')
        ? doctor.toJSON()
        : { ...doctor };
    delete plain.contact;
    delete plain.userId;
    delete plain.verifiedBy;

    // --- the public availability surface ----------------------------------
    plain.availability = Array.isArray(plain.availability) ? plain.availability : [];
    plain.weeklyWorkingHours = (Array.isArray(plain.weeklyWorkingHours)
        ? plain.weeklyWorkingHours
        : []).map((entry) => ({
        day: entry.day,
        start: entry.start,
        end: entry.end,
    }));
    plain.timeZone = typeof plain.timeZone === 'string' && plain.timeZone.trim()
        ? plain.timeZone
        : null;
    plain.slotDurationMinutes = getSlotDurationMinutes(plain);

    return plain;
};

// ---------------------------------------------------------------------------
// Medicines (products)
// ---------------------------------------------------------------------------

/**
 * Escapes the REGEX metacharacters of a literal string.
 *
 * The category filter is expressed as a regular expression so the comparison
 * can be case-insensitive, but the value the visitor supplied is a LITERAL
 * category name and never a pattern. Every metacharacter is therefore escaped
 * before the value is placed into the expression, so a category such as
 * `Pain Relief (Rx)` can never be read as a capture group and a category such
 * as `C++` can never be read as a quantifier.
 *
 * @param {string} value
 * @returns {string} the value, safe to embed in a regular expression
 */
const escapeRegExp = (value) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** GET /medicine_info - paginated catalogue with filters. */
router.get('/medicine_info', paginationValidation, handleValidation, async (req, res) => {
    try {
        const {
            search = '',
            minPrice = 0,
            maxPrice = Number.MAX_SAFE_INTEGER,
            minExcellentReview = 0,
            category = '',
            top_rated,
            sort = '',
            page = 1,
            limit = 12,
        } = req.query;

        const query = {};
        if (search) query.medicine_name = { $regex: search, $options: 'i' };
        if (minPrice || maxPrice !== Number.MAX_SAFE_INTEGER) {
            query.price = { $gte: Number(minPrice), $lte: Number(maxPrice) };
        }
        if (minExcellentReview) query.excellent_review_percent = { $gte: Number(minExcellentReview) };
        // The CATEGORY filter.
        //
        // It used to be a plain equality comparison (`query.category = category`),
        // which is CASE SENSITIVE: a visitor who selected "Pain Relief" saw an
        // empty catalogue whenever the stored value was spelled with a
        // different casing.
        //
        // The comparison is now an ANCHORED, CASE-INSENSITIVE exact match. It
        // still matches the WHOLE category and nothing else, so "Pain" never
        // matches "Pain Relief" and "Pain Relief Extra" never matches
        // "Pain Relief". The supplied value is escaped first, so it is always
        // treated as a literal category name and never as a pattern.
        //
        // A repeated `category` parameter arrives as an ARRAY (Express parses
        // `?category=a&category=b` into `['a', 'b']`), so the alternatives are
        // combined into a single expression - the same OR behaviour the
        // previous equality comparison had. An omitted or empty category still
        // adds NO restriction at all.
        if (category) {
            const requestedCategories = (Array.isArray(category) ? category : [category])
                .filter((value) => typeof value === 'string' && value.trim() !== '');
            if (requestedCategories.length) {
                const pattern = requestedCategories
                    .map((value) => `^${escapeRegExp(value.trim())}$`)
                    .join('|');
                query.category = { $regex: pattern, $options: 'i' };
            }
        }
        if (top_rated !== undefined) query.top_rated = top_rated === 'true';

        let sortOption = {};
        if (sort === 'price-asc') sortOption.price = 1;
        else if (sort === 'price-desc') sortOption.price = -1;
        else if (sort === 'review-desc') sortOption.excellent_review_percent = -1;

        const skip = (Number(page) - 1) * Number(limit);
        const medicines = await Medicine.find(query)
            .sort(sortOption)
            .skip(skip)
            .limit(Number(limit));
        const total = await Medicine.countDocuments(query);

        return res.json({
            medicines,
            total,
            page: Number(page),
            pages: Math.ceil(total / Number(limit)),
        });
    } catch (err) {
        console.error('Error fetching medicines:', err);
        return res.status(500).json({ error: 'Error fetching medicines' });
    }
});

/** GET /medicine_info/search?q= */
router.get('/medicine_info/search', async (req, res) => {
    try {
        const { q } = req.query;
        if (!q) {
            return res.status(400).json({ error: 'Search query is required' });
        }
        const medicines = await Medicine.find({
            medicine_name: { $regex: q, $options: 'i' }
        });
        console.log(`Search results for "${q}":`, medicines.length);
        return res.json(medicines);
    } catch (err) {
        console.error('Error searching medicines:', err);
        return res.status(500).json({ error: 'Error searching medicines' });
    }
});

/** GET /medicine_info/:id */
router.get('/medicine_info/:id', async (req, res) => {
    try {
        if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
            return res.status(400).json({ error: 'Invalid medicine ID' });
        }
        const medicine = await Medicine.findById(req.params.id);
        if (!medicine) {
            return res.status(404).json({ error: 'Medicine not found' });
        }
        console.log(`Fetched medicine: ${medicine.medicine_name}`);
        return res.json(medicine);
    } catch (err) {
        console.error('Error fetching medicine:', err);
        return res.status(500).json({ error: 'Error fetching medicine' });
    }
});

/**
 * PATCH /medicine_info/:id/stock - Admin only.
 *
 * Body:
 *   { operation: 'set',    onHand: 25, reason: 'Stock count' }
 *   { operation: 'adjust', delta: -2,  reason: 'Damaged units' }
 *
 * The required `Idempotency-Key` header makes a repeated manual operation
 * resolve to the original audit result instead of changing stock again.
 *
 * `reservedStock` is not accepted. It is owned exclusively by the reservation,
 * release and consumption workflows.
 */
router.patch(
    '/medicine_info/:id/stock',
    requireAdmin,
    writeLimiter,
    rejectUnknownFields(['operation', 'onHand', 'delta', 'reason']),
    inventoryStockAdjustmentValidation,
    handleValidation,
    async (req, res) => {
        try {
            const result = await applyManualStockOperation({
                productId: req.params.id,
                operation: req.body.operation,
                onHand: req.body.onHand,
                delta: req.body.delta,
                reason: req.body.reason,
                idempotencyKey: req.get('Idempotency-Key'),
                actor: {
                    userId: req.user._id,
                    role: req.user.role,
                },
            });

            return res.json(result);
        } catch (err) {
            if (err instanceof StockError) {
                return res.status(err.status).json({ error: err.message, code: err.code });
            }
            if (err instanceof TransactionUnavailableError) {
                return res.status(503).json({ error: err.message });
            }
            console.error('Error updating medicine stock:', err.name, err.message);
            return res.status(500).json({ error: 'Error updating medicine stock' });
        }
    }
);

/**
 * GET /admin/inventory/audit-history - Admin only.
 *
 * Query:
 *   page       - 1-based page number (default 1)
 *   limit      - records per page, 1-100 (default 20)
 *   medicineId - optional medicine ObjectId filter
 */
router.get(
    '/admin/inventory/audit-history',
    requireAdmin,
    inventoryAuditHistoryValidation,
    handleValidation,
    async (req, res) => {
        try {
            const {
                page = 1,
                limit = 20,
                medicineId,
            } = req.query;
            const query = medicineId ? { medicineId } : {};
            const skip = (Number(page) - 1) * Number(limit);
            // The filtered form matches the declared Phase 5 compound index.
            // The unfiltered form still has a deterministic newest-first sort.
            const sort = medicineId
                ? { medicineId: 1, occurredAt: -1 }
                : { occurredAt: -1, _id: -1 };

            const [auditLogs, total] = await Promise.all([
                InventoryAuditLog.find(query)
                    .sort(sort)
                    .skip(skip)
                    .limit(Number(limit))
                    .lean(),
                InventoryAuditLog.countDocuments(query),
            ]);

            return res.json({
                auditLogs,
                total,
                page: Number(page),
                pages: Math.ceil(total / Number(limit)),
            });
        } catch (err) {
            console.error('Error fetching inventory audit history:', err.name, err.message);
            return res.status(500).json({ error: 'Error fetching inventory audit history' });
        }
    }
);

/** PATCH /medicine_info/:id/top-rated - admin only. */
router.patch('/medicine_info/:id/top-rated', requireAdmin, writeLimiter, medicineIdParamValidation, handleValidation, async (req, res) => {
    try {
        const medicine = await Medicine.findById(req.params.id);
        if (!medicine) {
            return res.status(404).json({ error: 'Medicine not found' });
        }
        const newStatus = !medicine.top_rated;
        const updatedMedicine = await Medicine.findByIdAndUpdate(
            req.params.id,
            { top_rated: newStatus },
            { new: true }
        );
        console.log(`Toggled top_rated for ${medicine.medicine_name} to ${newStatus}`);
        return res.json({ top_rated: updatedMedicine.top_rated });
    } catch (err) {
        console.error('Error updating top-rated status:', err);
        return res.status(500).json({ error: 'Error updating top-rated status' });
    }
});

/** DELETE /medicine_info/:id - admin only. */
router.delete('/medicine_info/:id', requireAdmin, writeLimiter, medicineIdParamValidation, handleValidation, async (req, res) => {
    try {
        const result = await Medicine.deleteOne({ _id: req.params.id });
        if (result.deletedCount === 0) {
            return res.status(404).json({ error: 'Medicine not found' });
        }
        console.log(`Deleted medicine ID: ${req.params.id}`);
        return res.json({ deletedCount: result.deletedCount });
    } catch (err) {
        console.error('Error deleting medicine:', err);
        return res.status(500).json({ error: 'Error deleting medicine' });
    }
});

/** POST /medicine_info - create a product. Admin only. */
router.post('/medicine_info', requireAdmin, writeLimiter, medicineCreateValidation, handleValidation, async (req, res) => {
    try {
        const {
            medicine_name,
            image_url,
            price,
            composition,
            uses,
            side_effects,
            manufacturer,
            category,
            excellent_review_percent = 0,
            average_review_percent = 0,
            poor_review_percent = 0,
        } = req.body;

        const totalReviews = Number(excellent_review_percent) + Number(average_review_percent) + Number(poor_review_percent);
        if (totalReviews > 100) {
            return res.status(400).json({ error: 'Review percentages cannot sum to more than 100%' });
        }

        const existingMedicine = await Medicine.findOne({ medicine_name });
        if (existingMedicine) {
            return res.status(400).json({ error: 'Medicine with this name already exists' });
        }

        const medicine = new Medicine({
            medicine_name,
            image_url,
            price: Number(price),
            composition,
            uses,
            side_effects,
            manufacturer,
            category: category || 'Others',
            excellent_review_percent: Number(excellent_review_percent),
            average_review_percent: Number(average_review_percent),
            poor_review_percent: Number(poor_review_percent),
        });

        await medicine.save();
        console.log(`Added medicine: ${medicine_name}`);
        return res.json({ insertedId: medicine._id });
    } catch (err) {
        console.error('Error adding medicine:', err);
        return res.status(500).json({ error: 'Error adding medicine' });
    }
});

// ---------------------------------------------------------------------------
// Doctors
// ---------------------------------------------------------------------------

/** GET /doctor_info/specializations - registered before /doctor_info/:id. */
router.get('/doctor_info/specializations', async (req, res) => {
    try {
        const specializations = await Doctor.distinct('specializations', publicDoctorFilter());
        console.log(`Fetched ${specializations.length} unique specializations`);
        return res.json(specializations);
    } catch (err) {
        console.error('Error fetching specializations:', err);
        return res.status(500).json({ error: 'Error fetching specializations' });
    }
});

/** GET /doctor_info/locations - distinct approved-doctor locations. */
router.get('/doctor_info/locations', async (req, res) => {
    try {
        const locations = await Doctor.distinct('location', publicDoctorFilter());
        const validLocations = locations
            .filter(
                (value) =>
                    typeof value === 'string' && value.trim() !== ''
            )
            .map((value) => value.trim())
            .sort((a, b) => a.localeCompare(b));
        console.log(`Fetched ${validLocations.length} unique locations`);
        return res.json(validLocations);
    } catch (err) {
        console.error('Error fetching locations:', err);
        return res.status(500).json({ error: 'Error fetching locations' });
    }
});

/** GET /doctor_info - paginated directory with filters. */
router.get('/doctor_info', paginationValidation, handleValidation, async (req, res) => {
    try {
        const {
            search = '',
            minPrice = 0,
            maxPrice = Number.MAX_SAFE_INTEGER,
            minRating = 0,
            specializations = '',
            availability = '',
            location = '',
            sort = '',
            page = 1,
            limit = 6,
        } = req.query;

        const query = {};
        if (search) query.name = { $regex: search, $options: 'i' };
        if (minPrice || maxPrice !== Number.MAX_SAFE_INTEGER) {
            query.consultation_fee = { $gte: Number(minPrice), $lte: Number(maxPrice) };
        }
        if (minRating) query.rating = { $gte: Number(minRating) };
        if (specializations) query.specializations = { $regex: specializations, $options: 'i' };
        // The LOCATION filter. Anchored, case-insensitive exact match. The
        // supplied value is escaped first so regex metacharacters are treated
        // as literals and never as patterns.
        const trimmedLocation = (location || '').trim();
        if (trimmedLocation) {
            query.location = {
                $regex: `^${escapeRegExp(trimmedLocation)}$`,
                $options: 'i',
            };
        }

        // The AVAILABILITY filter.
        //
        // It used to match ONLY the legacy `availability` array (the weekday
        // names). The doctor dashboard writes the canonical
        // `weeklyWorkingHours` list instead, so a doctor who configured their
        // schedule in the dashboard was INVISIBLE to this filter even though
        // the public catalogue displayed their schedule.
        //
        // The condition therefore accepts BOTH representations of "works on
        // this weekday". It is added as an `$and` clause, because
        // `publicDoctorFilter()` contributes its own top-level `$or` and a
        // second top-level `$or` would silently replace it.
        const catalogueFilter = {
            ...query,
            ...publicDoctorFilter(),
        };
        if (availability) {
            catalogueFilter.$and = [
                {
                    $or: [
                        { availability: { $in: [availability] } },
                        { 'weeklyWorkingHours.day': availability },
                    ],
                },
            ];
        }

        let sortOption = {};
        if (sort === 'fee-asc') sortOption.consultation_fee = 1;
        else if (sort === 'fee-desc') sortOption.consultation_fee = -1;
        else if (sort === 'rating-desc') sortOption.rating = -1;

        const skip = (Number(page) - 1) * Number(limit);
        const doctors = await Doctor.find(catalogueFilter)
            .sort(sortOption)
            .skip(skip)
            .limit(Number(limit));
        const total = await Doctor.countDocuments(catalogueFilter);

        return res.json({
            doctors: doctors.map(publicDoctorPayload),
            total,
            page: Number(page),
            pages: Math.ceil(total / Number(limit)),
        });
    } catch (err) {
        console.error('Error fetching doctors:', err);
        return res.status(500).json({ error: 'Error fetching doctors' });
    }
});

/** GET /doctor_info/search?q= */
router.get('/doctor_info/search', async (req, res) => {
    try {
        const { q } = req.query;
        if (!q) {
            return res.status(400).json({ error: 'Search query is required' });
        }
        const doctors = await Doctor.find({
            name: { $regex: q, $options: 'i' },
            ...publicDoctorFilter(),
        });
        console.log(`Search results for "${q}":`, doctors.length);
        return res.json(doctors.map(publicDoctorPayload));
    } catch (err) {
        console.error('Error searching doctors:', err);
        return res.status(500).json({ error: 'Error searching doctors' });
    }
});

/** GET /doctor_info/:id */
router.get('/doctor_info/:id', async (req, res) => {
    try {
        if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
            return res.status(400).json({ error: 'Invalid doctor ID' });
        }
        const doctor = await Doctor.findOne({
            _id: req.params.id,
            ...publicDoctorFilter(),
        });
        if (!doctor) {
            return res.status(404).json({ error: 'Doctor not found' });
        }
        console.log(`Fetched doctor: ${doctor.name}`);
        return res.json(publicDoctorPayload(doctor));
    } catch (err) {
        console.error('Error fetching doctor:', err);
        return res.status(500).json({ error: 'Error fetching doctor' });
    }
});

/** PUT /doctor_info/:id - admin only. */
router.put('/doctor_info/:id', requireAdmin, writeLimiter, doctorUpdateValidation, handleValidation, async (req, res) => {
    try {
        const updates = req.body;
        const allowedUpdates = [
            'name', 'image', 'qualifications', 'specializations', 'availability',
            'department', 'experience', 'contact', 'hospital', 'consultation_fee',
            'location', 'rating', 'top_rated'
        ];
        const isValidUpdate = Object.keys(updates).every((key) => allowedUpdates.includes(key));
        if (!isValidUpdate) {
            return res.status(400).json({ error: 'Invalid updates' });
        }
        const doctor = await Doctor.findByIdAndUpdate(req.params.id, updates, { new: true, runValidators: true });
        if (!doctor) {
            return res.status(404).json({ error: 'Doctor not found' });
        }
        console.log(`Updated doctor: ${doctor.name}`);
        return res.json(doctor);
    } catch (err) {
        console.error('Error updating doctor:', err);
        return res.status(500).json({ error: 'Error updating doctor' });
    }
});

/** PATCH /doctor_info/:id/top-rated - admin only. */
router.patch('/doctor_info/:id/top-rated', requireAdmin, writeLimiter, doctorIdParamValidation, handleValidation, async (req, res) => {
    try {
        const doctor = await Doctor.findById(req.params.id);
        if (!doctor) {
            return res.status(404).json({ error: 'Doctor not found' });
        }
        const newStatus = !doctor.top_rated;
        const updatedDoctor = await Doctor.findByIdAndUpdate(
            req.params.id,
            { top_rated: newStatus },
            { new: true }
        );
        console.log(`Toggled top_rated for ${doctor.name} to ${newStatus}`);
        return res.json({ top_rated: updatedDoctor.top_rated });
    } catch (err) {
        console.error('Error updating top-rated status:', err);
        return res.status(500).json({ error: 'Error updating top-rated status' });
    }
});

/** DELETE /doctor_info/:id - admin only. */
router.delete('/doctor_info/:id', requireAdmin, writeLimiter, doctorIdParamValidation, handleValidation, async (req, res) => {
    try {
        const result = await Doctor.deleteOne({ _id: req.params.id });
        if (result.deletedCount === 0) {
            return res.status(404).json({ error: 'Doctor not found' });
        }
        console.log(`Deleted doctor ID: ${req.params.id}`);
        return res.json({ deletedCount: result.deletedCount });
    } catch (err) {
        console.error('Error deleting doctor:', err);
        return res.status(500).json({ error: 'Error deleting doctor' });
    }
});

/**
 * GET /doctors/:doctorId/availability
 * Matches `endpoints.doctorAvailability(id)` in the frontend contract.
 */
const getDoctorAvailability = async (req, res) => {
    try {
        const doctorId = req.params.doctorId;
        if (!mongoose.Types.ObjectId.isValid(doctorId)) {
            return res.status(400).json({ error: 'Invalid doctor ID' });
        }
        const doctor = await Doctor.findOne({
            _id: doctorId,
            ...publicDoctorFilter(),
        });
        if (!doctor) {
            return res.status(404).json({ error: 'Doctor not found' });
        }

        const { startDate } = req.query;
        const today = startDate ? new Date(startDate) : new Date();
        today.setHours(0, 0, 0, 0);

        // Use default working hours if not specified
        const workingHours = doctor.workingHours || { start: '09:00', end: '17:00' };
        const workingStartHour = parseInt(workingHours.start.split(':')[0], 10);
        const workingEndHour = parseInt(workingHours.end.split(':')[0], 10);

        const availability = [];
        const days = 30;

        for (let i = 0; i < days; i++) {
            const currentDate = new Date(today);
            currentDate.setDate(today.getDate() + i);

            // Skip weekends (optional, adjust based on requirements)
            if (currentDate.getDay() === 0 || currentDate.getDay() === 6) continue;

            // Get existing appointments for this date
            const startOfDay = new Date(currentDate);
            const endOfDay = new Date(currentDate);
            endOfDay.setDate(currentDate.getDate() + 1);

            const appointments = await Appointment.find({
                doctorId,
                date: { $gte: startOfDay, $lt: endOfDay },
            });

            // Generate available time slots
            const availableTimes = [];
            for (let hour = workingStartHour; hour < workingEndHour; hour++) {
                const time = `${hour.toString().padStart(2, '0')}:00`;
                if (!appointments.some((appt) => appt.time === time)) {
                    availableTimes.push(time);
                }
            }

            if (availableTimes.length > 0) {
                availability.push({
                    date: currentDate.toISOString().split('T')[0],
                    times: availableTimes,
                });
            }
        }

        return res.json({ availability });
    } catch (err) {
        console.error('Error fetching doctor availability:', err);
        return res.status(500).json({ error: 'Error fetching availability' });
    }
};

router.get('/doctors/:doctorId/availability', getDoctorAvailability);
// Convenience alias matching the /doctor_info naming used elsewhere.
router.get('/doctor_info/:id/availability', getDoctorAvailability);

// ---------------------------------------------------------------------------
// Reviews
// ---------------------------------------------------------------------------

/** POST /reviews */
router.post('/reviews', reviewLimiter, reviewValidation, handleValidation, async (req, res) => {
    try {
        const { name, email, feedback, rating } = req.body;
        const review = new Review({ name, email, feedback, rating });
        await review.save();
        console.log(`Created review for ${email}: ${rating} stars`);
        return res.json({ insertedId: review._id });
    } catch (err) {
        console.error('Error creating review:', err);
        return res.status(500).json({ error: 'Error creating review' });
    }
});

/** GET /reviews */
router.get('/reviews', async (req, res) => {
    try {
        const reviews = await Review.find().sort({ date: -1 });
        console.log(`Fetched ${reviews.length} reviews`);
        return res.json(reviews);
    } catch (err) {
        console.error('Error fetching reviews:', err);
        return res.status(500).json({ error: 'Error fetching reviews' });
    }
});

// ---------------------------------------------------------------------------
// Articles & categories
// ---------------------------------------------------------------------------

/** GET /articles */
router.get('/articles', paginationValidation, handleValidation, async (req, res) => {
    try {
        const { page = 1, limit = 10, category, sortBy } = req.query;
        const query = category ? { category } : {};
        const sort = sortBy === 'publication_year_asc' ? { publication_year: 1 } : { publication_year: -1 };
        const skip = (parseInt(page, 10) - 1) * parseInt(limit, 10);
        const articles = await Article.find(query)
            .sort(sort)
            .skip(skip)
            .limit(parseInt(limit, 10));
        const totalArticles = await Article.countDocuments(query);
        const pages = Math.ceil(totalArticles / parseInt(limit, 10));
        console.log(`Fetched ${articles.length} articles, page ${page}, limit ${limit}, total pages ${pages}`);
        return res.json({ articles, pages, totalArticles });
    } catch (err) {
        console.error('Error fetching articles:', err);
        return res.status(500).json({ error: 'Error fetching articles' });
    }
});

/** GET /articles/search?q= - registered before /articles/:id. */
router.get('/articles/search', async (req, res) => {
    try {
        const { q } = req.query;
        if (!q) {
            return res.status(400).json({ error: 'Search query is required' });
        }
        const articles = await Article.find({
            title: { $regex: q, $options: 'i' }
        }).limit(10);
        console.log(`Search found ${articles.length} articles for query: ${q}`);
        return res.json(articles);
    } catch (err) {
        console.error('Error searching articles:', err);
        return res.status(500).json({ error: 'Error searching articles' });
    }
});

/** GET /articles/:id */
router.get('/articles/:id', async (req, res) => {
    try {
        if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
            return res.status(400).json({ error: 'Invalid article ID' });
        }
        const article = await Article.findById(req.params.id);
        if (!article) {
            return res.status(404).json({ error: 'Article not found' });
        }
        console.log(`Fetched article: ${article.title}`);
        return res.json(article);
    } catch (err) {
        console.error('Error fetching article:', err);
        return res.status(500).json({ error: 'Error fetching article' });
    }
});

/** GET /categories */
router.get('/categories', async (req, res) => {
    try {
        const categories = await Article.distinct('category');
        console.log('Fetched categories:', categories);
        return res.json(categories);
    } catch (err) {
        console.error('Error fetching categories:', err);
        return res.status(500).json({ error: 'Error fetching categories' });
    }
});

module.exports = router;

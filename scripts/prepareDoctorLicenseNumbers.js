/**
 * Prepares the `doctor_info` collection for the unique sparse index on
 * `licenseNumber` (Module 4).
 *
 * Run with:  npm run doctor:prepare-licenses
 *
 * WHAT IT DOES
 * ------------
 * 1. Reports how many profiles exist and how many carry a licence number.
 * 2. Removes licence numbers that are null, empty or whitespace-only with
 *    `$unset` - the field is REMOVED from the document, never stored as an
 *    empty string or a null. (The sparse index only indexes documents where
 *    the field is present, so an absent licence number never collides.)
 * 3. Normalises the remaining licence numbers (trim + upper case) so
 *    ` bmdc-1 ` and `BMDC-1` are recognised as the same number.
 * 4. REPORTS duplicate licence numbers for manual resolution. It NEVER
 *    deletes or merges a doctor record automatically.
 * 5. Creates the unique sparse index ONLY when no duplicates remain. If
 *    duplicates exist the index is skipped and the conflicting ids are
 *    printed, so a human can resolve them first.
 *
 * The script never removes a doctor profile.
 */
const path = require('path');
const dotenv = require('dotenv');
const mongoose = require('mongoose');

dotenv.config({ path: path.join(__dirname, '..', '.env.local') });
dotenv.config();

const { Doctor, normalizeLicenseNumber } = require(path.join(__dirname, '..', 'models'));

const lines = [];
const log = (message = '') => {
    lines.push(message);
    console.log(message);
};

const run = async () => {
    const uri = process.env.MONGODB_URI;
    if (!uri) {
        log('❌ MONGODB_URI is not defined. Add it to .env.local.');
        process.exitCode = 1;
        return;
    }

    await mongoose.connect(uri);
    log('=== doctor_info licence number preparation ===');
    log(`Connected to ${mongoose.connection.name}`);

    const collection = mongoose.connection.collection('doctor_info');
    const total = await collection.countDocuments({});

    // --- 1. Report --------------------------------------------------------
    const present = await collection.countDocuments({ licenseNumber: { $exists: true } });
    log('');
    log(`Total doctor profiles            : ${total}`);
    log(`Profiles with a licence field     : ${present}`);

    // --- 2. Remove null / empty / whitespace-only values -------------------
    // `$unset` removes the field entirely so the sparse index ignores it.
    //
    // NOTE: `{ licenseNumber: null }` also matches documents where the field
    // is MISSING, so the `$exists: true` guard is required. Without it every
    // profile without a licence number would be listed as "removed".
    const removable = await collection.find({
        licenseNumber: { $exists: true },
        $or: [
            { licenseNumber: null },
            { licenseNumber: '' },
            { licenseNumber: { $in: ['   ', '\t', '\n', '\r'] } },
        ],
    }).toArray();

    if (removable.length) {
        const ids = removable.map((doc) => doc._id);
        const result = await collection.updateMany(
            { _id: { $in: ids } },
            { $unset: { licenseNumber: '' } }
        );
        log('');
        log(`Removed ${result.modifiedCount} null/empty licence value(s) with $unset:`);
        removable.forEach((doc) => log(`   - ${doc._id}`));
    } else {
        log('');
        log('No null/empty/whitespace-only licence values found - nothing to $unset.');
    }

    // --- 3. Normalise the remaining values --------------------------------
    const withLicense = await collection.find({
        licenseNumber: { $exists: true, $ne: null },
    }).toArray();

    let normalised = 0;
    for (const doc of withLicense) {
        const next = normalizeLicenseNumber(doc.licenseNumber);
        if (next === undefined) continue;
        if (next !== doc.licenseNumber) {
            await collection.updateOne({ _id: doc._id }, { $set: { licenseNumber: next } });
            normalised += 1;
        }
    }
    log(`Normalised ${normalised} licence value(s) (trimmed + upper-cased).`);

    // --- 4. Detect duplicates ----------------------------------------------
    const finalDocs = await collection.find({
        licenseNumber: { $exists: true, $ne: null },
    }).toArray();

    const byValue = new Map();
    for (const doc of finalDocs) {
        const value = normalizeLicenseNumber(doc.licenseNumber);
        if (!value) continue;
        if (!byValue.has(value)) byValue.set(value, []);
        byValue.get(value).push(doc._id);
    }

    const duplicates = [...byValue.entries()].filter(([, ids]) => ids.length > 1);

    log('');
    log(`Distinct non-empty licence numbers : ${byValue.size}`);
    log(`Duplicate licence numbers           : ${duplicates.length}`);

    if (duplicates.length) {
        log('');
        log('⚠️  DUPLICATES FOUND - the unique index was NOT created.');
        log('   These need manual resolution (no record was deleted or modified):');
        duplicates.forEach(([value, ids]) => {
            log(`   - "${value}"`);
            ids.forEach((id) => log(`       ${id}`));
        });
        log('');
        log('   Resolve them by correcting or removing the duplicated licence');
        log('   number, then run this script again.');
        process.exitCode = 2;
        return;
    }

    // --- 5. Create the unique sparse index --------------------------------
    log('');
    const indexName = 'licenseNumber_1';
    try {
        await collection.createIndex(
            { licenseNumber: 1 },
            { unique: true, sparse: true, name: indexName, background: true }
        );
        log('✅ Unique sparse index on licenseNumber is in place.');
    } catch (err) {
        log(`❌ Could not create the unique sparse index: ${err.message}`);
        process.exitCode = 1;
        return;
    }

    const indexes = await collection.indexes();
    log('');
    log('Current doctor_info indexes:');
    indexes.forEach((index) => log(`   ${JSON.stringify(index)}`));
};

run()
    .catch((err) => {
        log(`❌ Preparation failed: ${err.message}`);
        process.exitCode = 1;
    })
    .finally(async () => {
        await mongoose.disconnect().catch(() => {});
    });

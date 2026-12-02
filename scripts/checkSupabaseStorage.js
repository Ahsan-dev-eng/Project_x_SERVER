/**
 * READ-ONLY health check for the Supabase Storage configuration used by the
 * medical document endpoints.
 *
 * Run with:  npm run supabase:check
 *
 * It NEVER writes, creates, modifies or deletes a bucket or an object. It
 * only validates the configuration and inspects the bucket settings.
 *
 * No secret value is ever printed.
 */
const path = require('path');
const dotenv = require('dotenv');

dotenv.config({ path: path.join(__dirname, '..', '.env.local') });
dotenv.config();

const { createClient } = require('@supabase/supabase-js');
const {
    REQUIRED_STORAGE_BUCKET,
    REQUIRED_MIME_TYPES,
    isPublishableKey,
    isValidSupabaseUrl,
} = require(path.join(__dirname, '..', 'services', 'supabaseClient'));

const lines = [];
const push = (text) => lines.push(text);

const url = (process.env.SUPABASE_URL || '').trim();
const secretKey = (process.env.SUPABASE_SECRET_KEY || '').trim();
const bucket = (process.env.SUPABASE_STORAGE_BUCKET || '').trim();

push('SUPABASE STORAGE CHECK');
push('='.repeat(72));
push('');
push('CONFIGURATION');
push('-'.repeat(72));

let failed = false;

if (!url) {
    push('❌ SUPABASE_URL is not set');
    failed = true;
} else if (!isValidSupabaseUrl(url)) {
    push('❌ SUPABASE_URL is not a valid http(s) URL');
    failed = true;
} else {
    push(`✅ SUPABASE_URL is set (project host: ${url.replace(/^https?:\/\//, '').split('/')[0]})`);
}

if (!secretKey) {
    push('❌ SUPABASE_SECRET_KEY is not set');
    failed = true;
} else if (isPublishableKey(secretKey)) {
    push('❌ SUPABASE_SECRET_KEY is a PUBLISHABLE/ANON key.');
    push('   The backend needs the server-side secret key (starts with "sb_secret_").');
    push('   A publishable key is subject to Storage RLS and cannot write to a private bucket.');
    push('   Fix: Supabase Dashboard -> Project Settings -> API Keys -> copy the "secret" key.');
    failed = true;
} else {
    // Only the kind is reported - never the value.
    const kind = secretKey.startsWith('sb_secret_') ? 'sb_secret_ (new secret key)' : 'legacy secret/service_role key';
    push(`✅ SUPABASE_SECRET_KEY is set (${kind})`);
}

if (!bucket) {
    push('❌ SUPABASE_STORAGE_BUCKET is not set');
    failed = true;
} else {
    push(`✅ SUPABASE_STORAGE_BUCKET is set ("${bucket}")`);
    if (bucket !== REQUIRED_STORAGE_BUCKET) {
        push(`⚠️  Expected the bucket "${REQUIRED_STORAGE_BUCKET}".`);
    }
}

push('');
push('BUCKET');
push('-'.repeat(72));

if (failed) {
    push('❌ Skipped the bucket checks because the configuration is invalid.');
    push('');
    push('RESULT: FAILED - fix the configuration above and run this again.');
    console.log(lines.join('\n'));
    process.exit(1);
}

const client = createClient(url, secretKey, {
    auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
});


(async () => {
    // listBuckets requires elevated privileges - it proves the key can see
    // the project at all.
    const listed = await client.storage.listBuckets();
    if (listed.error) {
        push(`❌ Could not list buckets: ${listed.error.code || listed.error.name} | ${listed.error.message}`);
        push('   The key does not have the privileges the backend needs.');
        failed = true;
    } else {
        const names = (listed.data || []).map((b) => b.name);
        push(`✅ Bucket list retrieved (${names.length} visible).`);
        if (!names.includes(bucket)) {
            push(`❌ The bucket "${bucket}" does not exist in this project.`);
            push('   Fix: Supabase Dashboard -> Storage -> Create a new bucket named exactly');
            push(`        "${bucket}" (leave "Public bucket" OFF).`);
            failed = true;
        } else {
            push(`✅ The bucket "${bucket}" exists.`);
        }
    }

    if (!failed) {
        // getBucket reports the bucket settings, including privacy and the
        // accepted MIME types.
        const info = await client.storage.getBucket(bucket);
        if (info.error) {
            push(`⚠️  Could not read the bucket settings: ${info.error.code || info.error.name} | ${info.error.message}`);
            push('   The bucket exists but the key cannot read its configuration.');
        } else {
            const data = info.data || {};
            if (data.public === true) {
                push('❌ The bucket is PUBLIC. Medical documents must never be publicly readable.');
                push('   Fix: Supabase Dashboard -> Storage -> open the bucket -> disable "Public bucket".');
                failed = true;
            } else {
                push('✅ The bucket is PRIVATE.');
            }

            const allowed = Array.isArray(data.allowed_mime_types) ? data.allowed_mime_types : null;
            if (allowed === null) {
                push('✅ No MIME type restriction is configured (all types are accepted).');
            } else {
                const missingTypes = REQUIRED_MIME_TYPES.filter((type) => !allowed.includes(type));
                if (missingTypes.length) {
                    push(`❌ The bucket does not accept: ${missingTypes.join(', ')}`);
                    push('   Uploading one of these types fails with HTTP 415.');
                    push('   Fix: Supabase Dashboard -> Storage -> bucket settings ->');
                    push('        "Allowed MIME types" -> add the missing types (or clear the restriction).');
                    failed = true;
                } else {
                    push(`✅ The bucket accepts all required MIME types (${REQUIRED_MIME_TYPES.join(', ')}).`);
                }
            }

            if (typeof data.file_size_limit === 'number') {
                const limitMb = Math.round(data.file_size_limit / (1024 * 1024));
                push(`ℹ️  Bucket file size limit: ${limitMb} MB (the backend allows 10 MB).`);
                if (data.file_size_limit < 10 * 1024 * 1024) {
                    push('⚠️  The bucket limit is smaller than the backend limit - large uploads will fail.');
                }
            }
        }
    }

    push('');
    push('='.repeat(72));
    push(failed
        ? 'RESULT: FAILED - see the messages above.'
        : 'RESULT: OK - the storage configuration is ready for medical documents.');
    console.log(lines.join('\n'));
    process.exit(failed ? 1 : 0);
})().catch((err) => {
    console.log(lines.join('\n'));
    console.error('Check failed:', err.message);
    process.exit(1);
});

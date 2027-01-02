// Create (or with --reset-password, reset) an Cyverax Horus Shield admin account in
// the configured database (DATABASE_URL / DB_* env, SQLite by default).
//
//   npm run create-admin -- --email you@example.com --password '...' --name 'Your Name'
//   ADMIN_EMAIL=you@example.com ADMIN_PASSWORD='...' npm run create-admin
//   npm run create-admin -- --email you@example.com --password 'new...' --reset-password
import { initDb, closeDb, getDbConfig } from '../server/db/index';
import { createAuthUser, findAuthUserByEmail, setAuthUserPassword } from '../server/auth';

function argValue(flag: string): string {
  const idx = process.argv.indexOf(flag);
  return idx >= 0 ? process.argv[idx + 1] || '' : '';
}

async function main() {
  const email = (argValue('--email') || process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const password = argValue('--password') || process.env.ADMIN_PASSWORD || '';
  const name = argValue('--name') || process.env.ADMIN_NAME || '';
  const reset = process.argv.includes('--reset-password');

  if (!email || !password) {
    console.error('Usage: npm run create-admin -- --email <email> --password <password> [--name <name>] [--reset-password]');
    process.exit(1);
  }
  if (password.length < 8) {
    console.error('Password must be at least 8 characters long.');
    process.exit(1);
  }

  await initDb();
  console.log(`Database: ${getDbConfig().description}`);
  const existing = await findAuthUserByEmail(email);
  if (existing && !reset) {
    console.error(`Account ${email} already exists. Use --reset-password to reset its password.`);
    await closeDb();
    process.exit(1);
  }
  if (existing && reset) {
    await setAuthUserPassword(email, password);
    console.log(`Password reset for ${email}.`);
  } else {
    const admin = await createAuthUser({ email, password, name: name || undefined, role: 'admin' });
    console.log(`Admin account created: ${admin.email} (${admin.id})`);
  }
  await closeDb();
}

main().catch(async (err) => {
  console.error('Failed to create admin:', err?.message || err);
  await closeDb().catch(() => undefined);
  process.exit(1);
});

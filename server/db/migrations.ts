import type { Knex } from 'knex';

// ---------------------------------------------------------------------------
// Schema migrations, written once against the Knex schema builder so the
// same migration set runs on PostgreSQL (primary), Microsoft SQL Server,
// MySQL / MariaDB, and SQLite. No dialect-specific raw SQL.
//
// Migrations live in code (not loose files) because the production server
// is a single esbuild bundle (dist/server.cjs); a custom migration source
// lets Knex run them identically in dev (tsx) and production.
//
// Tables:
//   auth_users  Local operator accounts (email + argon2 password hash).
//   documents   One row per record of every schemaless SIEM collection
//               (agents, alerts, vulnerabilities, cases, API keys, ...).
//               The record itself is stored as JSON in `data`; `collection`
//               + `id` is the primary key and `sort_order` preserves the
//               in-app ordering across restarts.
//   app_state   Key/value JSON documents for singleton state (dashboard
//               aggregates, system config, integrations config, IP lists,
//               per-agent inventories, generated auth secret, ...).
// ---------------------------------------------------------------------------

export interface Migration {
  name: string;
  up: (knex: Knex) => Promise<void>;
  down: (knex: Knex) => Promise<void>;
}

export const migrations: Migration[] = [
  {
    name: '001_initial_schema',
    async up(knex) {
      if (!(await knex.schema.hasTable('auth_users'))) {
        await knex.schema.createTable('auth_users', (t) => {
          t.string('id', 64).primary();
          t.string('email', 320).notNullable().unique();
          t.string('name', 255).notNullable().defaultTo('');
          t.text('password_hash', 'longtext').notNullable();
          t.string('role', 64).notNullable().defaultTo('operator');
          t.integer('disabled').notNullable().defaultTo(0);
          t.string('created_at', 64).notNullable();
          t.string('updated_at', 64).notNullable();
        });
      }
      if (!(await knex.schema.hasTable('documents'))) {
        await knex.schema.createTable('documents', (t) => {
          t.string('collection', 128).notNullable();
          t.string('id', 255).notNullable();
          t.text('data', 'longtext').notNullable();
          t.integer('sort_order').notNullable().defaultTo(0);
          t.string('updated_at', 64).notNullable();
          t.primary(['collection', 'id']);
          t.index(['collection', 'sort_order'], 'documents_collection_order_idx');
        });
      }
      if (!(await knex.schema.hasTable('app_state'))) {
        await knex.schema.createTable('app_state', (t) => {
          t.string('key', 191).primary();
          t.text('value', 'longtext').notNullable();
          t.string('updated_at', 64).notNullable();
        });
      }
    },
    async down(knex) {
      await knex.schema.dropTableIfExists('app_state');
      await knex.schema.dropTableIfExists('documents');
      await knex.schema.dropTableIfExists('auth_users');
    },
  },
  {
    // MFA (TOTP) + multi-instance membership for operator accounts.
    name: '002_mfa_instances',
    async up(knex) {
      if (!(await knex.schema.hasColumn('auth_users', 'mfa_secret'))) {
        await knex.schema.alterTable('auth_users', (t) => {
          t.text('mfa_secret', 'longtext').nullable();
          t.integer('mfa_enabled').notNullable().defaultTo(0);
          t.text('instance_ids', 'longtext').nullable();
        });
      }
    },
    async down(knex) {
      await knex.schema.alterTable('auth_users', (t) => {
        t.dropColumn('mfa_secret'); t.dropColumn('mfa_enabled'); t.dropColumn('instance_ids');
      });
    },
  },
  {
    // Workstream E: session revocation (token version), TOTP replay
    // protection (last consumed counter), pending MFA secret so the
    // active factor is never disabled before a replacement confirms.
    name: '003_session_revocation_totp_replay',
    async up(knex) {
      if (!(await knex.schema.hasColumn('auth_users', 'token_version'))) {
        await knex.schema.alterTable('auth_users', (t) => {
          t.integer('token_version').notNullable().defaultTo(0);
          t.bigInteger('mfa_last_counter').nullable();
          t.text('mfa_pending_secret', 'longtext').nullable();
        });
      }
    },
    async down(knex) {
      await knex.schema.alterTable('auth_users', (t) => {
        t.dropColumn('token_version'); t.dropColumn('mfa_last_counter');
        t.dropColumn('mfa_pending_secret');
      });
    },
  },
  {
    // Phase 4D index/query audit. Hot paths audited: state load
    // (documents ordered by collection, sort_order -- covered by
    // documents_collection_order_idx), diff deletes/upserts
    // (collection + id IN (...) -- covered by the PK), app_state by key
    // (PK), auth by email (unique) / id (PK). The one uncovered scan was
    // auth_users ORDER BY created_at (operator list) and per-collection
    // recency checks (documents collection + updated_at, used by
    // retention/backup verification queries). No index on the JSON
    // `data` payload: the read model is in-memory by design, and a
    // payload index would only tax every write.
    name: '004_scale_indexes',
    async up(knex) {
      await knex.schema.alterTable('documents', (t) => {
        t.index(['collection', 'updated_at'], 'documents_collection_updated_idx');
      }).catch(() => undefined); // already exists on re-run in some dialects
      await knex.schema.alterTable('auth_users', (t) => {
        t.index(['created_at'], 'auth_users_created_idx');
      }).catch(() => undefined);
    },
    async down(knex) {
      await knex.schema.alterTable('documents', (t) => {
        t.dropIndex(['collection', 'updated_at'], 'documents_collection_updated_idx');
      }).catch(() => undefined);
      await knex.schema.alterTable('auth_users', (t) => {
        t.dropIndex(['created_at'], 'auth_users_created_idx');
      }).catch(() => undefined);
    },
  },
  {
    // Phase 57: email-address verification state. NULL = not proven
    // yet (every pre-existing account starts honestly unverified --
    // nothing backfills a proof that never happened); a timestamp is
    // set only by the hashed, expiring verification-token flow or a
    // verified IdP email claim. Verification is tracked and surfaced,
    // not a sign-in gate, so no-SMTP installs are never locked out.
    name: '005_email_verification',
    async up(knex) {
      if (!(await knex.schema.hasColumn('auth_users', 'email_verified_at'))) {
        await knex.schema.alterTable('auth_users', (t) => {
          t.string('email_verified_at', 64).nullable();
        });
      }
    },
    async down(knex) {
      await knex.schema.alterTable('auth_users', (t) => {
        t.dropColumn('email_verified_at');
      });
    },
  },
];

/** Knex custom migration source backed by the in-code list above. */
export const migrationSource = {
  getMigrations: async () => migrations.map((m) => m.name),
  getMigrationName: (name: string) => name,
  getMigration: async (name: string) => {
    const migration = migrations.find((m) => m.name === name);
    if (!migration) throw new Error(`Unknown migration ${name}`);
    return migration;
  },
};

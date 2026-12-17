import type { Express } from 'express';
import { registerArchiveRoutes } from './archive';
import { registerBackupRoutes } from './backup';
import { mdmDeviceCount, registerMdmRoutes } from './mdm';
import { registerPentestRoutes } from './pentest';
import { registerSuitesRoutes } from './suites';
import type { SuitesContext } from './suitesStore';

// Single registration point for the Cyverax suites workstream so server.ts
// needs only one import + one call (plus the device/webhook auth exemption).
export function registerSuitesModules(app: Express, getAgents: () => any[]): void {
  const ctx: SuitesContext = { getAgents, getMdmDeviceCount: mdmDeviceCount };
  registerSuitesRoutes(app, ctx);
  registerMdmRoutes(app, ctx);
  registerArchiveRoutes(app, ctx);
  registerBackupRoutes(app, ctx);
  registerPentestRoutes(app, ctx);
}

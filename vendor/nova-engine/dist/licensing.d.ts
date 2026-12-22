export interface LicenseState {
    licensed: boolean;
    plan?: string;
    deviceLimit: number;
    expiresAt?: string | null;
}
export interface LicenseProvider {
    current(): Promise<LicenseState> | LicenseState;
}
export declare class DeviceCapGuard {
    private opts;
    constructor(opts: {
        provider: LicenseProvider;
        countDevices: () => Promise<number> | number;
        unlicensedLimit?: number;
    });
    canEnroll(): Promise<{
        allowed: boolean;
        reason: string;
        devices: number;
        limit: number;
    }>;
}
/** Integrity hook: verify shipped files against a hash manifest.
 *  Honest limit: this detects tampering/corruption; nothing shipped to a
 *  customer machine is fully copy-proof. */
export interface IntegrityManifest {
    files: Record<string, string>;
}
export declare function verifyIntegrity(manifest: IntegrityManifest, readFile: (path: string) => Buffer | null): {
    ok: boolean;
    mismatched: string[];
    missing: string[];
};

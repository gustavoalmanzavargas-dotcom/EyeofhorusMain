export interface UpdateManifest {
    app: string;
    version: string;
    url: string;
    sha256: string;
    releasedAt: string;
    rolloutPercent?: number;
    signature: string;
}
export declare function canonicalManifestBytes(m: Omit<UpdateManifest, "signature">): Buffer;
export declare function verifyManifestSignature(m: UpdateManifest, publicKeyPem: string): boolean;
export declare function sha256Hex(data: Buffer | string): string;
export declare function verifyArtifactHash(data: Buffer, expectedSha256: string): boolean;
/** Compare semver-ish versions: returns >0 if a>b, <0 if a<b, 0 if equal. */
export declare function compareVersions(a: string, b: string): number;
/** Deterministic staged-rollout bucket: same install id always lands the same. */
export declare function inRollout(installId: string, app: string, version: string, rolloutPercent: number): boolean;
export interface UpdateDecision {
    update: boolean;
    reason: string;
}
export declare function decideUpdate(opts: {
    currentVersion: string;
    manifest: UpdateManifest;
    publicKeyPem: string;
    installId: string;
}): UpdateDecision;

// Licensing / protection HOOKS. Enforcement stays in host apps (compiled-in
// caps, signed licenses, obfuscated shipping builds — per Gustavo's rules the
// cap must not live in an editable file). The engine only provides the shared
// check shapes so every app enforces the same way.
import { sha256Hex } from "./updates.js";
import { timingSafeEqual } from "./security.js";
export class DeviceCapGuard {
    opts;
    constructor(opts) {
        this.opts = opts;
    }
    async canEnroll() {
        const [state, devices] = await Promise.all([this.opts.provider.current(), this.opts.countDevices()]);
        const limit = state.licensed ? state.deviceLimit : (this.opts.unlicensedLimit ?? 15);
        if (state.licensed && state.expiresAt && Date.now() > Date.parse(state.expiresAt)) {
            const fallback = this.opts.unlicensedLimit ?? 15;
            return { allowed: devices < fallback, reason: "license expired — unlicensed cap applies", devices, limit: fallback };
        }
        return devices < limit
            ? { allowed: true, reason: `${devices}/${limit} devices`, devices, limit }
            : { allowed: false, reason: `device limit reached (${devices}/${limit}) — a signed license lifts this`, devices, limit };
    }
}
export function verifyIntegrity(manifest, readFile) {
    const mismatched = [], missing = [];
    for (const [path, expected] of Object.entries(manifest.files)) {
        const data = readFile(path);
        if (data === null) {
            missing.push(path);
            continue;
        }
        if (!timingSafeEqual(sha256Hex(data), expected.toLowerCase()))
            mismatched.push(path);
    }
    return { ok: mismatched.length === 0 && missing.length === 0, mismatched, missing };
}

import type { Bytes } from "../shared/binary.ts";
import { type CodeRange, readNativeImage } from "./image.ts";

// discord_media_core.dll refuses to enable Krisp unless the host executable
// (DiscordDevelopment.exe / Discord.exe) carries a valid Authenticode signature
// from Discord Inc. The Phoenix patch rewrites machine code inside that host, so
// WinVerifyTrust reports TRUST_E_BAD_DIGEST and Krisp stays unavailable.
//
// The engine's host check (libdiscord/media_engine/sys/krisp/krisp/src/host_check.rs)
// funnels every outcome into a small status function that returns a KrispStatus:
//
//     0 = Pending, 1 = Pending, 2 = Available, 3 = AvailableWithoutBvc, 4 = Unavailable
//
// On the "signature not valid" branch it logs
// "krisp: host not verified as signed by Discord, Krisp is not enabled" and then
// loads 4 into the low byte of the return register:
//
//     mov  rcx, rbp
//     call <drop the signature verdict>
//     mov  bl, 4          <-- patched to 2 (Available)
//     jmp  <epilogue>
//
// Reporting Available keeps the verdict's ownership/drop logic and all surrounding
// control flow untouched, so the engine builds the Krisp stage instead of falling
// back to Standard noise suppression.
const verdict = [0x48, 0x89, 0xe9, 0xe8, undefined, undefined, undefined, undefined, 0xb3, undefined, 0xe9];
const unavailable = 0x04;
const available = 0x02;

export class MissingKrispHostCheckError extends Error {
    constructor(message = "No Krisp host signature check found in discord_media_core.dll.") {
        super(message);
    }
}

function matches(bytes: Bytes, sequence: (number | undefined)[]) {
    const found: number[] = [];
    const first = sequence[0] as number;
    for (let offset = bytes.indexOf(first); offset >= 0; offset = bytes.indexOf(first, offset + 1)) {
        if (offset + sequence.length > bytes.length) {
            break;
        }
        if (sequence.every((byte, index) => byte === undefined || bytes[offset + index] === byte)) {
            found.push(offset);
        }
    }
    return found;
}

export function patchKrispHostCheck(bytes: Bytes) {
    const { format, image, text } = readNativeImage(bytes);
    if (format !== "PE") {
        return undefined;
    }

    const code = image.section(text, true);
    const candidates = matches(code.bytes, verdict);
    if (!candidates.length) {
        throw new MissingKrispHostCheckError();
    }
    if (candidates.length > 1) {
        throw new MissingKrispHostCheckError(
            `Ambiguous Krisp host signature check (${candidates.length} matches).`
        );
    }

    const offset = candidates[0];
    const reference: CodeRange = { start: code.address + offset, end: code.address + offset + verdict.length };
    // Confirming the site belongs to one unwind-covered function keeps the match
    // honest if the surrounding code is rebuilt.
    image.functionLookup(code)(reference, verdict.length);

    const status = offset + 9;
    if (code.bytes[status] === available) {
        // Already patched - keep the call idempotent.
        return undefined;
    }
    if (code.bytes[status] !== unavailable) {
        throw new Error("Unexpected Krisp host signature verdict value.");
    }
    code.bytes[status] = available;

    return {
        offsets: [code.bytes.byteOffset - bytes.byteOffset + status],
        length: 1
    };
}
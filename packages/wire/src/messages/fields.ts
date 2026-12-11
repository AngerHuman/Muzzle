import { Transform } from "@muzzle/validator";

/**
 * JSON allows `-0`, so a peer can put one on the wire and `JSON.parse` hands
 * it back unchanged (`JSON.stringify` then writes it as `0`, so the two ends
 * would disagree). The decoded value is canonicalized to `0` before its range
 * checks run, which is why this is a transform placed nearest the field.
 */
export const NoNegativeZero = Transform((value) => (Object.is(value, -0) ? 0 : value));

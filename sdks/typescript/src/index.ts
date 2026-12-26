/** Immutable snapshot provided by the host for one routing invocation. */
export interface Request {
  readonly method: string;
  readonly uri: string;
  readonly source: string;
  readonly listener: string;
  readonly transport: string;
  /** Decimal strings preserve the full range of the host's integer values. */
  readonly revision: string;
  readonly transactionId: string | null;
  readonly generation: string;
  readonly stateSchema: number;
}

/** A proposed action; the native host validates and commits it. */
export type Decision =
  | { kind: "respond"; status: number; reason: string }
  | { kind: "relay"; uri: string }
  | { kind: "drop" }
  | { kind: "continue-native" };

export function respond(status: number, reason: string): Decision {
  if (!Number.isInteger(status) || status < 100 || status > 699 ||
      !reason.length || reason.length > 128 || /[^ -~]/.test(reason)) {
    throw new RangeError("invalid SIP response");
  }
  return { kind: "respond", status, reason };
}

export function relay(uri: string): Decision {
  return { kind: "relay", uri };
}

export function drop(): Decision {
  return { kind: "drop" };
}

export function continueNative(): Decision {
  return { kind: "continue-native" };
}

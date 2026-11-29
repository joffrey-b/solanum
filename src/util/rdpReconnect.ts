// When an RDP tab connects again by itself (RdpView). Only a connection that
// was lost (EndKind.Lost: the network, a server that stopped answering) starts
// it; while it runs, a failed attempt (the server still unreachable) goes on.
// A refused login, a refused or unanswered certificate, a server that ended
// the session (signed out, taken over) or the user's Disconnect stop it: those
// would not get better by trying again, and a certificate question asked
// again every few seconds would invite a click-through. As the SSH tabs: the
// wait doubles from 5 s up to 60 s, each ±20 %, with no attempt limit.

import { EndKind } from "./rdpWire";

export const RECONNECT_BASE_MS = 5000;
export const RECONNECT_MAX_MS = 60000;

/** The wait before attempt `attempt` (1-based); `random` is in [0, 1). */
export function reconnectDelay(attempt: number, random: number = Math.random()): number {
  const base = Math.min(RECONNECT_MAX_MS, RECONNECT_BASE_MS * 2 ** Math.max(0, attempt - 1));
  const jittered = base * (0.8 + random * 0.4);
  return Math.round(Math.min(RECONNECT_MAX_MS, Math.max(RECONNECT_BASE_MS, jittered)));
}

/** Whether a session that ended this way is tried again by itself, given
 * whether the tab is already doing so. */
export function retriesAfter(code: number, retrying: boolean): boolean {
  if (code === EndKind.Lost) return true;
  return retrying && code === EndKind.Failed;
}

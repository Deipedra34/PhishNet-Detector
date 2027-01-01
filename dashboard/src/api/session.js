// Who is logged in to the dashboard. The session itself lives in HttpOnly cookies this
// code can't read; only the account's name and role, as the API reports them, are kept
// here - in memory, so a reload asks the API again.

import { useSyncExternalStore } from "react";

let current = null;
const listeners = new Set();

/** The logged-in user ({id, username, role}), or null (also when the API key is used instead). */
export function getSessionUser() {
  return current;
}

export function setSessionUser(user) {
  current = typeof user?.username === "string" ? user : null;
  listeners.forEach((listener) => listener());
}

function subscribe(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** The logged-in user; the component re-renders when it changes. */
export function useSessionUser() {
  return useSyncExternalStore(subscribe, getSessionUser, () => null);
}

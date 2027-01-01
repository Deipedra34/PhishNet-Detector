import { afterEach, describe, expect, it, vi } from "vitest";
import { UNAUTHORIZED_EVENT, createApiClient, defaultClient } from "./client.js";

const ALICE = { id: 1, username: "alice", role: "admin" };

function answer(status, body) {
  return { ok: status < 400, status, headers: { get: () => null }, json: async () => body };
}

/** A server whose access cookie has expired; it works again after POST /api/auth/refresh. */
function expiredSession({ refreshable = true } = {}) {
  let valid = false;
  return vi.fn(async (url) => {
    if (url === "/api/auth/refresh") {
      valid = refreshable;
      return refreshable ? answer(200, ALICE) : answer(401, { error: "Not logged in." });
    }
    return valid ? answer(200, { scans: [], total: 0 }) : answer(401, { error: "Missing or invalid API key." });
  });
}

const refreshes = (fetchMock) => fetchMock.mock.calls.filter(([url]) => url === "/api/auth/refresh").length;

describe("account calls", () => {
  it("log in with JSON and keep the server's message when refused", async () => {
    const onUnauthorized = vi.fn();
    const fetchImpl = vi.fn(async () => answer(401, { error: "Wrong username or password" }));
    const client = createApiClient({ fetchImpl, onUnauthorized });

    await expect(client.login("alice", " secret ")).rejects.toMatchObject({
      kind: "auth",
      message: "Wrong username or password",
    });
    const [url, init] = fetchImpl.mock.calls[0];
    expect(url).toBe("/api/auth/login");
    expect(JSON.parse(init.body)).toEqual({ username: "alice", password: " secret " });
    expect(init.credentials).toBe("same-origin");
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it("manage users with the documented methods and paths", async () => {
    const fetchImpl = vi.fn(async (url, init) =>
      answer(200, url === "/api/users" && init.method === "GET" ? { users: [ALICE] } : ALICE));
    const client = createApiClient({ fetchImpl });

    expect(await client.users()).toEqual([ALICE]);
    await client.createUser({ username: "bob", password: "a good password", role: "user" });
    await client.updateUser(2, { role: "admin" });
    await client.disableUser(2);

    expect(fetchImpl.mock.calls.map(([url, init]) => `${init.method} ${url}`)).toEqual([
      "GET /api/users",
      "POST /api/users",
      "POST /api/users/2",
      "DELETE /api/users/2",
    ]);
  });
});

describe("session renewal", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("renews an expired session once and repeats the requests", async () => {
    const fetchMock = expiredSession();
    vi.stubGlobal("fetch", fetchMock);

    await Promise.all([defaultClient().history(), defaultClient().history()]);

    expect(refreshes(fetchMock)).toBe(1);
  });

  it("reports the rejection when the session can't be renewed", async () => {
    const fetchMock = expiredSession({ refreshable: false });
    vi.stubGlobal("fetch", fetchMock);
    const listener = vi.fn();
    window.addEventListener(UNAUTHORIZED_EVENT, listener);

    await expect(defaultClient().history()).rejects.toMatchObject({ kind: "auth" });

    window.removeEventListener(UNAUTHORIZED_EVENT, listener);
    expect(refreshes(fetchMock)).toBe(1);
    expect(listener).toHaveBeenCalledTimes(1);
  });
});

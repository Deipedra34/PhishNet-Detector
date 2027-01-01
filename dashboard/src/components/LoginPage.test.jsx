import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { API_KEY_STORAGE_KEY } from "../api/client.js";
import { setSessionUser } from "../api/session.js";
import Layout from "./Layout.jsx";

const KEY = "the-right-key-0123456789";

/** A server with accounts: a session starts with the right password and ends on logout. */
function fakeServer({ role = "user", loggedIn = false } = {}) {
  const user = { id: 1, username: "alice", role };
  let session = loggedIn;
  return vi.fn(async (url, init) => {
    const reply = (status, body) => ({
      ok: status < 400, status, headers: { get: () => null }, json: async () => body,
    });
    const refused = reply(401, { error: "Missing or invalid API key." });
    switch (url) {
      case "/api/auth/status":
        return reply(200, { accountsEnabled: true });
      case "/api/auth/login":
        session = JSON.parse(init.body).password === "right password";
        return session ? reply(200, user) : reply(401, { error: "Wrong username or password" });
      case "/api/auth/logout":
        session = false;
        return reply(200, { status: "ok" });
      case "/api/auth/check":
        return session || init.headers["X-API-Key"] === KEY ? reply(200, { status: "ok" }) : refused;
      default:
        return session ? reply(200, user) : refused;
    }
  });
}

function renderApp(options) {
  vi.stubGlobal("fetch", fakeServer(options));
  return render(
    <MemoryRouter>
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<p>dashboard pages</p>} />
        </Route>
      </Routes>
    </MemoryRouter>,
  );
}

async function logIn(password) {
  fireEvent.change(await screen.findByLabelText("Username"), { target: { value: "alice" } });
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: password } });
  fireEvent.click(screen.getByRole("button", { name: "Log in" }));
}

describe("logging in", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    setSessionUser(null);
  });

  it("asks for a login, reports a wrong one, and shows the pages after a right one", async () => {
    localStorage.setItem(API_KEY_STORAGE_KEY, "an-old-rotated-key-1234");
    renderApp();

    await logIn("wrong password");
    expect(await screen.findByRole("alert")).toHaveTextContent("Wrong username or password");
    expect(screen.queryByText("dashboard pages")).not.toBeInTheDocument();

    await logIn("right password");
    expect(await screen.findByText("dashboard pages")).toBeInTheDocument();
    expect(screen.getByText("alice")).toBeInTheDocument();
    expect(localStorage.getItem(API_KEY_STORAGE_KEY)).toBeNull();
    expect(JSON.stringify({ ...localStorage })).not.toContain("right password");
  });

  it("picks up an existing session and logs out of it", async () => {
    renderApp({ loggedIn: true });
    expect(await screen.findByText("dashboard pages")).toBeInTheDocument();

    fireEvent.click(await screen.findByRole("button", { name: "Log out" }));

    expect(await screen.findByRole("heading", { name: "Log in" })).toBeInTheDocument();
    expect(screen.queryByText("alice")).not.toBeInTheDocument();
  });

  it("still offers the API key instead, without a user in the header", async () => {
    renderApp();
    fireEvent.click(await screen.findByRole("button", { name: "Use an API key instead" }));
    fireEvent.change(screen.getByLabelText("API key"), { target: { value: KEY } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    expect(await screen.findByText("dashboard pages")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Log out" })).not.toBeInTheDocument();
  });

  it("shows the Users link to admins only", async () => {
    renderApp({ loggedIn: true, role: "admin" });
    expect(await screen.findByRole("link", { name: "Users" })).toBeInTheDocument();
  });

  it("hides the Users link from other users", async () => {
    renderApp({ loggedIn: true });
    await waitFor(() => expect(screen.getByText("alice")).toBeInTheDocument());
    expect(screen.queryByRole("link", { name: "Users" })).not.toBeInTheDocument();
  });
});

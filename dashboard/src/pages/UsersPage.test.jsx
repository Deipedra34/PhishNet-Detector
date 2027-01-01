import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setSessionUser } from "../api/session.js";
import UsersPage from "./UsersPage.jsx";

const ADMIN = { id: 1, username: "alice", role: "admin", disabled: false, lastLoginAt: "2027-01-01T10:00:00Z" };
const BOB = { id: 2, username: "bob", role: "user", disabled: false, lastLoginAt: null };

describe("UsersPage", () => {
  let users;
  let requests;

  beforeEach(() => {
    users = [ADMIN, { ...BOB }];
    requests = [];
    vi.stubGlobal("fetch", vi.fn(async (url, init) => {
      const body = typeof init.body === "string" ? JSON.parse(init.body) : undefined;
      const reply = (status, json) => ({
        ok: status < 400, status, headers: { get: () => null }, json: async () => json,
      });
      if (init.method === "GET") {
        return reply(200, { users });
      }
      requests.push([init.method, url, body]);
      if (url === "/api/users") {
        if (body.username === "bob") {
          return reply(409, { error: 'The username "bob" is already taken' });
        }
        users = [...users, { ...BOB, ...body, id: 3 }];
        return reply(201, users[2]);
      }
      users = [ADMIN, { ...users[1], ...(init.method === "DELETE" ? { disabled: true } : body) }];
      return reply(200, users[1]);
    }));
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    setSessionUser(null);
  });

  it("is for admins only", () => {
    setSessionUser({ ...BOB });
    render(<UsersPage />);
    expect(screen.getByText("Only admins can manage users.")).toBeInTheDocument();
    expect(fetch).not.toHaveBeenCalled();
  });

  it("creates a user, and says why when it can't", async () => {
    setSessionUser(ADMIN);
    render(<UsersPage />);
    await screen.findByText("bob");
    const add = (name) => {
      fireEvent.change(screen.getByLabelText("Username"), { target: { value: name } });
      fireEvent.change(screen.getByLabelText("Password"), { target: { value: "a good password" } });
      fireEvent.click(screen.getByRole("button", { name: "Add user" }));
    };

    add("bob");
    expect(await screen.findByRole("alert")).toHaveTextContent("already taken");

    add("carol");
    expect(await screen.findByText("carol")).toBeInTheDocument();
    expect(requests[1]).toEqual(
      ["POST", "/api/users", { username: "carol", password: "a good password", role: "user" }]);
    await waitFor(() => expect(screen.getByLabelText("Password")).toHaveValue(""));
  });

  it("changes a role, disables, and enables again", async () => {
    setSessionUser(ADMIN);
    render(<UsersPage />);
    fireEvent.change(await screen.findByLabelText("Role of bob"), { target: { value: "admin" } });
    await waitFor(() => expect(screen.getByLabelText("Role of bob")).toHaveValue("admin"));

    fireEvent.click(await screen.findByRole("button", { name: "Disable bob" }));
    const enable = await screen.findByRole("button", { name: "Enable bob" });
    await waitFor(() => expect(enable).toBeEnabled());
    fireEvent.click(enable);
    await screen.findByRole("button", { name: "Disable bob" });

    expect(requests).toEqual([
      ["POST", "/api/users/2", { role: "admin" }],
      ["DELETE", "/api/users/2", undefined],
      ["POST", "/api/users/2", { disabled: false }],
    ]);
  });

  it("doesn't offer admins to demote or disable themselves", async () => {
    setSessionUser(ADMIN);
    render(<UsersPage />);
    expect(await screen.findByLabelText("Role of alice")).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Disable alice" })).not.toBeInTheDocument();
  });

  it("sets a new password", async () => {
    setSessionUser(ADMIN);
    render(<UsersPage />);
    fireEvent.click(await screen.findByRole("button", { name: "New password for bob" }));
    fireEvent.change(screen.getByLabelText("New password for bob", { selector: "input" }),
      { target: { value: "another good one" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(requests).toEqual([["POST", "/api/users/2", { password: "another good one" }]]));
  });
});

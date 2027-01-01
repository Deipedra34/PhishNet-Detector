import { useCallback, useEffect, useState } from "react";
import { defaultClient } from "../api/client.js";
import { useSessionUser } from "../api/session.js";
import { formatDateTime } from "../format.js";
import { useI18n } from "../i18n/index.js";

const ROLES = ["user", "admin"];
const NEW_USER = { username: "", password: "", role: "user" };

/** User management, for admins: create accounts, change roles and passwords, disable and enable. */
export default function UsersPage() {
  const { t } = useI18n();
  const me = useSessionUser();
  const isAdmin = me?.role === "admin";
  const [users, setUsers] = useState(null);
  const [message, setMessage] = useState(null);
  const [busy, setBusy] = useState(false);
  const [newUser, setNewUser] = useState(NEW_USER);
  const [reset, setReset] = useState(null);

  const load = useCallback(async () => {
    try {
      setUsers(await defaultClient().users());
    } catch (e) {
      setMessage({ error: true, text: e.message });
    }
  }, []);

  useEffect(() => {
    if (isAdmin) {
      load();
    }
  }, [isAdmin, load]);

  /** Makes a change, says how it went, and shows the accounts as they are now. */
  async function change(action, done) {
    setBusy(true);
    setMessage(null);
    let ok = true;
    try {
      await action(defaultClient());
      setMessage({ error: false, text: done });
    } catch (e) {
      ok = false;
      setMessage({ error: true, text: e.message });
    }
    await load();
    setBusy(false);
    return ok;
  }

  async function create(event) {
    event.preventDefault();
    const user = { ...newUser, username: newUser.username.trim() };
    if (await change((client) => client.createUser(user), t("users.created", { username: user.username }))) {
      setNewUser(NEW_USER);
    }
  }

  async function savePassword(event) {
    event.preventDefault();
    const { id, username, password } = reset;
    if (await change((client) => client.updateUser(id, { password }), t("users.passwordSet", { username }))) {
      setReset(null);
    }
  }

  if (!isAdmin) {
    return (
      <section>
        <h1>{t("users.title")}</h1>
        <p className="empty">{t("users.adminsOnly")}</p>
      </section>
    );
  }

  return (
    <section>
      <h1>{t("users.title")}</h1>
      <p className="muted">{t("users.intro")}</p>

      <form className="filters" onSubmit={create} aria-label={t("users.add")}>
        <div className="filter">
          <label htmlFor="new-username">{t("login.username")}</label>
          <input
            id="new-username"
            type="text"
            autoComplete="off"
            required
            value={newUser.username}
            onChange={(event) => setNewUser({ ...newUser, username: event.target.value })}
          />
        </div>
        <div className="filter">
          <label htmlFor="new-password">{t("login.password")}</label>
          <input
            id="new-password"
            type="password"
            autoComplete="new-password"
            required
            value={newUser.password}
            onChange={(event) => setNewUser({ ...newUser, password: event.target.value })}
          />
        </div>
        <div className="filter">
          <label htmlFor="new-role">{t("users.role")}</label>
          <select
            id="new-role"
            value={newUser.role}
            onChange={(event) => setNewUser({ ...newUser, role: event.target.value })}
          >
            {ROLES.map((role) => (
              <option key={role} value={role}>
                {t(`users.role.${role}`)}
              </option>
            ))}
          </select>
        </div>
        <button type="submit" disabled={busy}>
          {t("users.add")}
        </button>
      </form>

      {message ? (
        <p className={message.error ? "error" : "muted"} role={message.error ? "alert" : "status"}>
          {message.text}
        </p>
      ) : null}

      {users === null ? (
        message ? null : <p className="muted">{t("common.loading")}</p>
      ) : (
        <div className="table-wrap" aria-busy={busy}>
          <table className="data-table">
            <thead>
              <tr>
                <th>{t("login.username")}</th>
                <th>{t("users.role")}</th>
                <th>{t("users.status")}</th>
                <th>{t("users.lastLogin")}</th>
                <th>{t("users.actions")}</th>
              </tr>
            </thead>
            <tbody>
              {users.map((user) => (
                <tr key={user.id}>
                  <td>
                    {user.username} {user.id === me.id ? <span className="muted">{t("users.you")}</span> : null}
                  </td>
                  <td>
                    <select
                      aria-label={t("users.roleOf", { username: user.username })}
                      value={user.role}
                      disabled={busy || user.id === me.id}
                      onChange={(event) => {
                        const role = event.target.value;
                        change((client) => client.updateUser(user.id, { role }),
                          t("users.roleChanged", { username: user.username }));
                      }}
                    >
                      {ROLES.map((role) => (
                        <option key={role} value={role}>
                          {t(`users.role.${role}`)}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td>
                    <span className={`state-badge ${user.disabled ? "tone-neutral" : "tone-good"}`}>
                      {t(user.disabled ? "users.disabled" : "users.enabled")}
                    </span>
                  </td>
                  <td className="nowrap">{user.lastLoginAt ? formatDateTime(user.lastLoginAt) : t("users.never")}</td>
                  <td>
                    {user.id === me.id ? null : (
                      <button
                        type="button"
                        className="link-button"
                        disabled={busy}
                        aria-label={t(user.disabled ? "users.enableUser" : "users.disableUser",
                          { username: user.username })}
                        onClick={() =>
                          user.disabled
                            ? change((client) => client.updateUser(user.id, { disabled: false }),
                              t("users.nowEnabled", { username: user.username }))
                            : change((client) => client.disableUser(user.id),
                              t("users.nowDisabled", { username: user.username }))
                        }
                      >
                        {t(user.disabled ? "users.enable" : "users.disable")}
                      </button>
                    )}
                    <button
                      type="button"
                      className="link-button"
                      disabled={busy}
                      aria-label={t("users.newPasswordFor", { username: user.username })}
                      onClick={() => setReset({ id: user.id, username: user.username, password: "" })}
                    >
                      {t("users.newPassword")}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {reset ? (
        <form className="filters" onSubmit={savePassword}>
          <div className="filter">
            <label htmlFor="reset-password">{t("users.newPasswordLabel", { username: reset.username })}</label>
            <input
              id="reset-password"
              type="password"
              autoComplete="new-password"
              required
              value={reset.password}
              onChange={(event) => setReset({ ...reset, password: event.target.value })}
            />
          </div>
          <button type="submit" disabled={busy}>
            {t("common.save")}
          </button>
          <button type="button" className="link-button" onClick={() => setReset(null)}>
            {t("common.cancel")}
          </button>
        </form>
      ) : null}
      <p className="muted small">{t("users.note")}</p>
    </section>
  );
}

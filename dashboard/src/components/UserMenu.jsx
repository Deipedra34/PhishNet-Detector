import { useState } from "react";
import { UNAUTHORIZED_EVENT, defaultClient } from "../api/client.js";
import { useSessionUser } from "../api/session.js";
import { useI18n } from "../i18n/index.js";

/** The logged-in username and the log-out button; nothing when the API key is used instead. */
export default function UserMenu() {
  const { t } = useI18n();
  const user = useSessionUser();
  const [message, setMessage] = useState(null);

  if (!user) {
    return null;
  }

  async function logOut() {
    try {
      await defaultClient().logout();
    } catch (e) {
      // Only the server can end the session, so don't pretend it has.
      setMessage(e.message);
      return;
    }
    setMessage(null);
    window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
  }

  return (
    <div className="user-menu">
      <span className="muted" title={t("user.loggedInAs", { username: user.username })}>
        {user.username}
      </span>
      <button type="button" className="link-button" onClick={logOut}>
        {t("user.logOut")}
      </button>
      {message ? (
        <span className="error" role="alert">
          {message}
        </span>
      ) : null}
    </div>
  );
}

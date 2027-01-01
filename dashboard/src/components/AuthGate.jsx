import { useEffect, useState } from "react";
import { ApiError, UNAUTHORIZED_EVENT, defaultClient } from "../api/client.js";
import { setSessionUser } from "../api/session.js";
import { useI18n } from "../i18n/index.js";
import ApiKeySetup from "./ApiKeySetup.jsx";
import LoginPage from "./LoginPage.jsx";

/**
 * Shows the pages once the server accepts this browser's login session or API key.
 * Until then it shows the login screen, or the key screen on a server without user
 * accounts. A server that can't be reached (or is older than 2.9.0 and has no keys)
 * still shows the pages, which report their own errors. If a request is rejected
 * later - the session ended, or the key was regenerated - the screen comes back.
 */
export default function AuthGate({ children }) {
  const { t } = useI18n();
  const [state, setState] = useState("checking");
  const [hasAccounts, setHasAccounts] = useState(false);

  useEffect(() => {
    let cancelled = false;

    async function askForCredentials() {
      let enabled = false;
      try {
        enabled = (await defaultClient().accountStatus()).accountsEnabled === true;
      } catch {
        // A server older than 3.7.0 has no accounts.
      }
      if (!cancelled) {
        setSessionUser(null);
        setHasAccounts(enabled);
        setState(enabled ? "needs-login" : "needs-key");
      }
    }

    async function check() {
      try {
        await defaultClient().authCheck();
      } catch (error) {
        // A rejection also fires UNAUTHORIZED_EVENT, which asks for credentials.
        if (!cancelled && !(error instanceof ApiError && error.kind === "auth")) {
          setState("ok");
        }
        return;
      }
      const user = await defaultClient().me().catch(() => null);
      if (!cancelled) {
        setSessionUser(user);
        setState("ok");
      }
    }

    window.addEventListener(UNAUTHORIZED_EVENT, askForCredentials);
    check();
    return () => {
      cancelled = true;
      window.removeEventListener(UNAUTHORIZED_EVENT, askForCredentials);
    };
  }, []);

  function loggedIn(user) {
    setSessionUser(user);
    setState("ok");
  }

  if (state === "checking") {
    return <p className="muted">{t("auth.connecting")}</p>;
  }
  if (state === "needs-login") {
    return <LoginPage onLoggedIn={loggedIn} onUseApiKey={() => setState("needs-key")} />;
  }
  if (state === "needs-key") {
    return (
      <>
        <ApiKeySetup onSaved={() => setState("ok")} />
        {hasAccounts ? (
          <button type="button" className="link-button" onClick={() => setState("needs-login")}>
            {t("login.useAccount")}
          </button>
        ) : null}
      </>
    );
  }
  return children;
}

import { useState } from "react";
import { createApiClient, getConfiguredBaseUrl, setStoredApiKey } from "../api/client.js";
import { useI18n } from "../i18n/index.js";

/**
 * The login screen. The server answers with HttpOnly session cookies, so neither the
 * password nor a token is ever kept by this page. A saved API key is forgotten on
 * login; otherwise it would keep the dashboard open after logging out.
 */
export default function LoginPage({ onLoggedIn, onUseApiKey }) {
  const { t, language } = useI18n();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState(null);

  async function logIn(event) {
    event.preventDefault();
    if (!username.trim() || !password) {
      setMessage(t("login.fillIn"));
      return;
    }
    setBusy(true);
    setMessage(null);
    let user;
    try {
      user = await createApiClient({ baseUrl: getConfiguredBaseUrl(), language }).login(username.trim(), password);
    } catch (e) {
      setBusy(false);
      setMessage(e.message);
      return;
    }
    setStoredApiKey("");
    onLoggedIn(user);
  }

  return (
    <section className="key-setup" aria-labelledby="login-title">
      <h1 id="login-title">{t("login.title")}</h1>
      <p>{t("login.intro")}</p>
      <form onSubmit={logIn}>
        <label htmlFor="login-username">{t("login.username")}</label>
        <input
          id="login-username"
          type="text"
          autoComplete="username"
          autoCapitalize="none"
          spellCheck={false}
          value={username}
          onChange={(event) => setUsername(event.target.value)}
          disabled={busy}
        />
        <label htmlFor="login-password">{t("login.password")}</label>
        <input
          id="login-password"
          type="password"
          autoComplete="current-password"
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          disabled={busy}
        />
        <button type="submit" disabled={busy}>
          {busy ? t("common.checking") : t("login.submit")}
        </button>
        {message ? (
          <p className="error" role="alert">
            {message}
          </p>
        ) : null}
      </form>
      <button type="button" className="link-button" onClick={onUseApiKey}>
        {t("login.useKey")}
      </button>
    </section>
  );
}

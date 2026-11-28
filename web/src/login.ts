import { api, ApiError, type AuthMethod } from "./api";
import { clear, h } from "./dom";

const REMEMBER_KEY = "leaseway.method";

// The backend sends the browser back to /?login_error=<code> when a
// single sign-on attempt fails.
const CALLBACK_ERRORS: Record<string, string> = {
  expired: "The sign-in took too long or was started in another browser. Try again.",
  state: "The sign-in could not be verified. Try again.",
  denied: "Your identity provider refused the sign-in.",
  failed: "Sign-in failed. Try again or use another method.",
};

function labelFor(m: AuthMethod, all: AuthMethod[]): string {
  const base = m.type === "userpass" ? "Username and password" : m.type === "ldap" ? "LDAP" : "Single sign-on";
  const clash = all.filter((x) => x.type === m.type).length > 1;
  return clash ? `${base} (${m.path})` : base;
}

function remembered(): string | null {
  try {
    return localStorage.getItem(REMEMBER_KEY);
  } catch {
    return null;
  }
}

function remember(id: string): void {
  try {
    localStorage.setItem(REMEMBER_KEY, id);
  } catch {
    // Private mode or blocked storage: the choice just is not remembered.
  }
}

function takeCallbackError(): string | undefined {
  const code = new URLSearchParams(location.search).get("login_error");
  if (!code) return undefined;
  history.replaceState(null, "", location.pathname);
  return CALLBACK_ERRORS[code] ?? CALLBACK_ERRORS.failed;
}

export function showLogin(root: HTMLElement, onSignedIn: (username: string) => void, notice?: string): void {
  clear(root);
  const first = notice ?? takeCallbackError();

  const body = h("div", { class: "login-body" });
  root.append(
    h(
      "main",
      { class: "login" },
      h("h1", { class: "wordmark", text: "Leaseway" }),
      h("p", { class: "lede", text: "Sign in with your OpenBao or Vault account to get short-lived database credentials." }),
      body,
      h(
        "footer",
        { class: "brand" },
        h("a", { attrs: { href: "https://digitalis.io", target: "_blank", rel: "noopener" } }, h("img", { attrs: { src: "/digitalis.png", alt: "Digitalis.io", width: "96", height: "39" } })),
      ),
    ),
  );

  const load = async () => {
    clear(body);
    body.append(h("p", { class: "empty", text: "Loading sign-in methods…" }));
    try {
      const methods = await api.methods();
      if (methods.length === 0) throw new Error("No sign-in methods are available.");
      render(methods);
    } catch (e) {
      clear(body);
      const retry = h("button", { text: "Try again", testid: "login:retry", attrs: { type: "button" } });
      retry.addEventListener("click", load);
      body.append(
        h("p", { class: "form-error", testid: "login:error", attrs: { role: "alert" }, text: e instanceof Error ? e.message : "Could not load sign-in methods." }),
        retry,
      );
    }
  };

  const render = (methods: AuthMethod[]) => {
    clear(body);
    const saved = remembered();
    let current = methods.find((m) => m.id === saved) ?? methods[0];

    const error = h("p", { class: "form-error", testid: "login:error", attrs: { role: "alert" } });
    error.hidden = true;
    const showError = (msg: string) => {
      error.textContent = msg;
      error.hidden = false;
    };
    if (first) showError(first);

    const fields = h("div", { class: "fields" });
    const submit = h("button", { class: "primary", testid: "login:submit", attrs: { type: "submit" } });
    const hint = h("p", { class: "hint", testid: "login:hint" });
    const username = h("input", {
      testid: "login-field-username",
      attrs: { id: "username", name: "username", autocomplete: "username" },
    });
    const password = h("input", {
      testid: "login-field-password",
      attrs: { id: "password", name: "password", type: "password", autocomplete: "current-password" },
    });
    fields.append(
      h("label", { attrs: { for: "username" }, text: "Username" }),
      username,
      h("label", { attrs: { for: "password" }, text: "Password" }),
      password,
    );

    const apply = () => {
      const sso = current.type === "oidc";
      fields.hidden = sso;
      hint.hidden = !sso;
      hint.textContent = "You will be sent to your identity provider to sign in.";
      submit.textContent = sso ? "Continue to sign in" : "Sign in";
    };

    let chooser: HTMLElement | null = null;
    if (methods.length > 1) {
      chooser = h("fieldset", { class: "methods", testid: "login:methods" }, h("legend", { text: "Sign in with" }));
      for (const m of methods) {
        const input = h("input", {
          testid: `login:method-${m.id}`,
          attrs: { type: "radio", name: "method", value: m.id, id: `method-${m.id}` },
        });
        input.checked = m.id === current.id;
        input.addEventListener("change", () => {
          current = m;
          remember(m.id);
          error.hidden = true;
          apply();
        });
        chooser.append(h("label", { class: "method" }, input, h("span", { text: labelFor(m, methods) })));
      }
    }

    const form = h(
      "form",
      {
        class: "login-form",
        attrs: { novalidate: "" },
        on: {
          submit: async (ev) => {
            ev.preventDefault();
            error.hidden = true;
            if (current.type !== "oidc" && (!username.value.trim() || !password.value)) {
              showError("Enter your username and password.");
              return;
            }
            submit.disabled = true;
            try {
              if (current.type === "oidc") {
                const { auth_url } = await api.startOidc(current.id);
                location.assign(auth_url);
                return; // the page is leaving; keep the button disabled
              }
              const res = await api.login(current.id, username.value.trim(), password.value);
              password.value = "";
              onSignedIn(res.username);
            } catch (e) {
              showError(
                e instanceof ApiError && e.status === 401
                  ? "Wrong username or password."
                  : e instanceof Error
                    ? e.message
                    : "Sign in failed.",
              );
              password.value = "";
              submit.disabled = false;
            }
          },
        },
      },
      chooser,
      fields,
      hint,
      error,
      submit,
    );
    body.append(form);
    apply();
    if (current.type !== "oidc") username.focus();
  };

  void load();
}

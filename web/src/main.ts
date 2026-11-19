import "@fontsource-variable/hanken-grotesk";
import "@fontsource-variable/jetbrains-mono";
import "./style.css";
import { api } from "./api";
import { showApp } from "./app";
import { showLogin } from "./login";

const root = document.getElementById("app")!;

function signedOut(notice?: string): void {
  showLogin(root, (u) => showApp(root, u, signedOut), notice);
}

// Restore the session after a reload; the cookie is HttpOnly so ask the backend.
api
  .session()
  .then((s) => showApp(root, s.username, signedOut))
  .catch(() => signedOut());

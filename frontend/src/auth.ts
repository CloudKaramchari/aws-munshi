// Sign-in state: the session token from the API, kept for this browser tab only.
const TOKEN_KEY = "munshi.token";

function store(): Storage | null {
  try {
    return window.sessionStorage;
  } catch {
    return null;
  }
}

export function setToken(token: string): void {
  store()?.setItem(TOKEN_KEY, token);
}

export function getToken(): string | null {
  return store()?.getItem(TOKEN_KEY) ?? null;
}

export function logout(): void {
  store()?.removeItem(TOKEN_KEY);
  location.assign("/");
}

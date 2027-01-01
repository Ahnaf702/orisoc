import { api } from "./api";

/** The browser has to offer the JSON forms of WebAuthn. Without them the page does not show passkeys. */
export function hasPasskeys(): boolean {
  return typeof PublicKeyCredential !== "undefined" && "parseRequestOptionsFromJSON" in PublicKeyCredential;
}

interface Asked<T> { state: string; options: T }
export interface Answer { state: string; answer: unknown }

export async function askPasskey(tenant: string): Promise<Answer> {
  const { state, options } = await api.post<Asked<PublicKeyCredentialRequestOptionsJSON>>(`/auth/passkey/begin?tenant=${encodeURIComponent(tenant)}`);
  const found = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) });
  if (!found) throw new Error("No passkey was chosen.");
  return { state, answer: (found as PublicKeyCredential).toJSON() };
}

export async function addPasskey(name: string, proof: { password: string; code: string }): Promise<void> {
  const { state, options } = await api.post<Asked<PublicKeyCredentialCreationOptionsJSON>>("/auth/passkeys/begin", proof);
  const made = await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) });
  if (!made) throw new Error("No passkey was made.");
  await api.post("/auth/passkeys", { state, name, answer: (made as PublicKeyCredential).toJSON() });
}
